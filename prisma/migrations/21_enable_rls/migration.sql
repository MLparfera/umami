-- Enable Row Level Security on all public tables.
--
-- Umami accesses Postgres via Prisma (typically the postgres / BYPASSRLS role),
-- so application queries continue to work. Supabase PostgREST uses the anon /
-- authenticated roles, which are denied by default when RLS is on and no
-- policies exist. This clears Advisor warnings:
--   - rls_disabled_in_public
--   - sensitive_columns_exposed (e.g. user.password)

DO $$
DECLARE
  r RECORD;
BEGIN
  FOR r IN
    SELECT n.nspname AS schemaname, c.relname AS tablename
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public'
      AND c.relkind IN ('r', 'p') -- ordinary + partitioned tables
      AND NOT c.relrowsecurity
  LOOP
    EXECUTE format('ALTER TABLE %I.%I ENABLE ROW LEVEL SECURITY', r.schemaname, r.tablename);
  END LOOP;
END $$;

-- Defense in depth: revoke direct table privileges from API roles when present
-- (roles exist on Supabase; skip gracefully on plain Postgres / Docker).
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
