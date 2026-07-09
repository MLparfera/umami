import 'dotenv/config';
import { defineConfig, env } from 'prisma/config';

export default defineConfig({
  datasource: {
    // Use direct connection for Prisma CLI (migrations) when using Supabase pooler
    url: process.env.DIRECT_DATABASE_URL || env('DATABASE_URL'),
  },
});
