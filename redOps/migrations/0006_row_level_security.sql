-- Turn on row-level security for every table redOps owns.
--
-- Why: hosted databases such as Supabase publish the "public" schema through a
-- web API that anyone holding the project's public key can call. With security
-- off, that would expose assessments and scan results. With it on and no
-- policies, that API can see nothing.
--
-- redOps is not affected: it connects as the table owner, and owners are not
-- subject to row-level security. If you ever connect as a different, non-owner
-- role, it will see no rows until you add policies for that role.
--
-- This covers the tables that exist now. A migration that adds a table must
-- enable row-level security on it too (a test enforces this).
DO $$
DECLARE
    t text;
BEGIN
    FOR t IN
        SELECT tablename FROM pg_tables
        WHERE schemaname = 'public' AND tableowner = current_user
    LOOP
        EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', t);
    END LOOP;
END $$;
