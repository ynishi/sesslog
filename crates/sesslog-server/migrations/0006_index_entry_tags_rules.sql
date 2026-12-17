-- The constraint of 0005 checked against the rows, and the two indexes by which
-- `derive_again` finds the derived rows that are behind, wherever they are. The
-- doc of `PgStore` in the crate lists them, with what each costs a write.
--
-- No statement here takes the lock that stops reads. `VALIDATE CONSTRAINT`
-- stops neither reads nor writes of `entry_tags`, and it always passes: what the
-- new constraint asks follows from what the old one asked. Each `CREATE INDEX`
-- holds back writes to `entry_tags` (a batch) while it builds, and does not
-- hold back reads. Before it takes its lock it waits for the transactions that
-- are writing the table to end, and the batches that come after queue behind it,
-- so the wait is bounded: when the lock is not had in time the migration fails,
-- changes nothing and leaves no record, and `sesslog-server migrate` is run
-- again. The indexes are built in the transaction, not by the concurrent form
-- of the statement: that form cannot run in a transaction, and one that failed
-- half way would leave an invalid index for a person to clean up. sqlx runs
-- this file in one transaction with its record, so a failed one leaves nothing.
--
-- The migration places no row. An entry with no derived row stays without one
-- until `derive_again` gives it one, and is in no index until then.
SET LOCAL lock_timeout = '5s';

ALTER TABLE entry_tags VALIDATE CONSTRAINT entry_tags_rules_of_added;

-- The derived rows that name rules, by their rules and then their arrival
-- number: a statement that finds the rows of one rules text reads this index in
-- the order of the arrival numbers. It holds nearly every derived row, those of
-- the current rules too, so it grows with the table and each batch adds a row
-- to it.
CREATE INDEX idx_entry_tags_derived_rules ON entry_tags (rules, ingest_seq)
    WHERE origin = 'derived' AND rules IS NOT NULL;

-- The derived rows no rules have derived yet, by their arrival number. A row
-- with no rules cannot be read in this order from the index above, which has to
-- be sorted for it. Its conditions are the constants the statements that find
-- these rows write.
CREATE INDEX idx_entry_tags_not_derived ON entry_tags (ingest_seq)
    WHERE origin = 'derived' AND rules IS NULL;
