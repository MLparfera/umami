-- Immediate remediation for Supabase Advisor:
--   - rls_disabled_in_public
--   - sensitive_columns_exposed
--
-- Paste into the Supabase SQL Editor and run, or apply via:
--   pnpm update-db
-- (migration: prisma/migrations/21_enable_rls)
--
-- Safe for Umami: Prisma connects as a BYPASSRLS role; PostgREST anon /
-- authenticated get deny-by-default with no policies.

DO $$
DECLARE
  r RECORD;
BEGIN
  FOR r IN
    SELECT n.nspname AS schemaname, c.relname AS tablename
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public'
      AND c.relkind IN ('r', 'p')
      AND NOT c.relrowsecurity
  LOOP
    EXECUTE format('ALTER TABLE %I.%I ENABLE ROW LEVEL SECURITY', r.schemaname, r.tablename);
  END LOOP;
END $$;

DO $$
DECLARE
  r RECORD;
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon')
     AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    FOR r IN
      SELECT n.nspname AS schemaname, c.relname AS tablename
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname = 'public'
        AND c.relkind IN ('r', 'p')
    LOOP
      EXECUTE format(
        'REVOKE ALL ON TABLE %I.%I FROM anon, authenticated',
        r.schemaname,
        r.tablename
      );
    END LOOP;
  END IF;
END $$;
