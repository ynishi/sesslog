-- The constraint on the rules of an entry's tags, changed; nothing else. The
-- doc of `PgStore` in the crate says what reads and writes the table, and
-- `postgres::tags` says how a derived row is made again.
--
-- A derived row of `entry_tags` may name no rules: its `rules` is NULL when no
-- rules have derived it yet, which is an absence and not a value, so no text
-- stands for it in the store's code or in its statements. Only a row of the
-- origin `added` must name none. The constraint of 0004, `entry_tags_rules_of_derived`
-- (a derived row names its rules), is replaced by `entry_tags_rules_of_added`.
--
-- Some comments of 0004 are out of date, and 0004 is not edited, since a
-- migration is kept by its checksum:
--
-- - A derived row is not replaced whenever it is derived again. A store makes
--   again only the rows of rules of a lower version than its own and the rows
--   no rules have derived yet; a row of a higher version, or of a rules text it
--   does not know, is left as it is, and no write of the store lowers a version.
-- - A row of `session_facts` is not current only when its rules are the
--   binary's: one of a higher version is left as it is, whatever its count.
--
-- Neither statement reads the table. Both take the lock that stops every use of
-- `entry_tags` (ACCESS EXCLUSIVE), and before they have it they wait for what is
-- running on the table, while every search and batch that comes after queues
-- behind them. The wait is bounded, so the service waits at most that long: when
-- the lock is not had in time the migration fails, changes nothing and leaves no
-- record, and `sesslog-server migrate` is run again. Once the lock is had the
-- migration commits at once. The new constraint is added `NOT VALID`, so no row
-- is read for it; 0006 validates it.
SET LOCAL lock_timeout = '5s';

ALTER TABLE entry_tags DROP CONSTRAINT entry_tags_rules_of_derived;
ALTER TABLE entry_tags ADD CONSTRAINT entry_tags_rules_of_added
    CHECK (origin = 'derived' OR rules IS NULL) NOT VALID;
