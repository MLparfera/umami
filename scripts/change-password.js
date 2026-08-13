/* eslint-disable no-console */
import 'dotenv/config';
import bcrypt from 'bcryptjs';
import chalk from 'chalk';
import pg from 'pg';
import prompts from 'prompts';

const SALT_ROUNDS = 10;
const DEFAULT_USERNAME = 'admin';
const DEFAULT_PASSWORD = 'umami';
// bcrypt hash of "umami" (matches prisma/migrations/01_init seed)
const DEFAULT_PASSWORD_HASH =
  '$2b$10$BUli0c.muyCW1ErNJc3jL.vFRFtFJWrT8/GcR4A.sUdCznaXiqFXa';

function printUsage() {
  console.log(`
Usage:
  pnpm change-password [username] [password]
  pnpm change-password --reset-default [username]
  pnpm change-password --sql [--reset-default] [username] [password]
  pnpm change-password --list

Options:
  --reset-default   Reset password to the default ("umami")
  --sql             Print SQL only (no database connection required)
  --list            List usernames currently in the database
  -h, --help        Show this help

Examples:
  pnpm change-password --sql --reset-default
  pnpm change-password --reset-default
  pnpm change-password admin 'MyNewSecurePassword'
`);
}

function parseArgs(argv) {
  const flags = new Set();
  const positionals = [];

  for (const arg of argv) {
    if (arg === '-h' || arg === '--help') {
      flags.add('help');
    } else if (arg === '--reset-default') {
      flags.add('reset-default');
    } else if (arg === '--sql') {
      flags.add('sql');
    } else if (arg === '--list') {
      flags.add('list');
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown option: ${arg}`);
    } else {
      positionals.push(arg);
    }
  }

  return { flags, positionals };
}

function getDatabaseUrl() {
  const databaseUrl = process.env.DIRECT_DATABASE_URL || process.env.DATABASE_URL;

  if (!databaseUrl) {
    throw new Error(
      'DATABASE_URL (or DIRECT_DATABASE_URL) is not set.\n' +
        'Set it in .env, or use --sql to print a reset statement for the Supabase SQL editor.',
    );
  }

  return databaseUrl;
}

function createClient() {
  return new pg.Client({ connectionString: getDatabaseUrl() });
}

function hashPassword(password) {
  return bcrypt.hashSync(password, SALT_ROUNDS);
}

function buildUpdateSql(username, passwordHash) {
  const escapedUsername = username.replace(/'/g, "''");
  const escapedHash = passwordHash.replace(/'/g, "''");

  return `UPDATE "user" SET password = '${escapedHash}', updated_at = NOW() WHERE username = '${escapedUsername}';`;
}

async function getCredentials({ flags, positionals }) {
  let [username, password] = positionals;

  if (flags.has('reset-default')) {
    return {
      username: username || DEFAULT_USERNAME,
      password: DEFAULT_PASSWORD,
      passwordHash: DEFAULT_PASSWORD_HASH,
    };
  }

  if (username && password) {
    return { username, password, passwordHash: hashPassword(password) };
  }

  const questions = [];

  if (!username) {
    questions.push({
      type: 'text',
      name: 'username',
      message: 'Username to update',
      initial: DEFAULT_USERNAME,
    });
  }

  if (!password) {
    questions.push(
      {
        type: 'password',
        name: 'password',
        message: 'New password',
      },
      {
        type: 'password',
        name: 'confirmation',
        message: 'Confirm new password',
      },
    );
  }

  const answers = await prompts(questions, {
    onCancel: () => {
      throw new Error('Cancelled.');
    },
  });

  if (answers.password !== undefined && answers.password !== answers.confirmation) {
    throw new Error("Passwords don't match.");
  }

  const resolvedPassword = password || answers.password;

  if (!resolvedPassword) {
    throw new Error('Password is required.');
  }

  return {
    username: username || answers.username,
    password: resolvedPassword,
    passwordHash: hashPassword(resolvedPassword),
  };
}

async function listUsers(client) {
  const { rows } = await client.query(
    `SELECT username, role, user_id
     FROM "user"
     WHERE deleted_at IS NULL
     ORDER BY username ASC`,
  );

  if (rows.length === 0) {
    console.log(chalk.yellow('No users found.'));
    return;
  }

  for (const user of rows) {
    console.log(`${chalk.greenBright(user.username)}  role=${user.role}  id=${user.user_id}`);
  }
}

async function changePassword(client, username, passwordHash) {
  const result = await client.query(
    `UPDATE "user"
     SET password = $1, updated_at = NOW()
     WHERE username = $2 AND deleted_at IS NULL
     RETURNING username`,
    [passwordHash, username],
  );

  if (result.rowCount === 0) {
    throw new Error(`User not found: ${username}`);
  }
}

async function main() {
  const { flags, positionals } = parseArgs(process.argv.slice(2));

  if (flags.has('help')) {
    printUsage();
    return;
  }

  if (flags.has('sql')) {
    const { username, passwordHash } = await getCredentials({ flags, positionals });
    console.log(buildUpdateSql(username, passwordHash));
    console.log();
    console.log(
      chalk.gray(
        flags.has('reset-default')
          ? `Run this in your database (e.g. Supabase SQL editor), then log in as "${username}" / "${DEFAULT_PASSWORD}".`
          : `Run this in your database (e.g. Supabase SQL editor), then log in as "${username}" with the new password.`,
      ),
    );
    return;
  }

  const client = createClient();

  try {
    await client.connect();

    if (flags.has('list')) {
      await listUsers(client);
      return;
    }

    const { username, passwordHash } = await getCredentials({ flags, positionals });
    await changePassword(client, username, passwordHash);

    console.log(`Password changed for user ${chalk.greenBright(username)}`);
    if (flags.has('reset-default')) {
      console.log(
        `Log in with username ${chalk.greenBright(username)} and password ${chalk.greenBright(DEFAULT_PASSWORD)}`,
      );
      console.log(chalk.yellow('Change this password immediately after logging in.'));
    }
  } finally {
    await client.end().catch(() => undefined);
  }
}

main().catch(error => {
  console.error(chalk.redBright(error.message || error));
  process.exit(1);
});
