CREATE TABLE feedback (
        id INTEGER PRIMARY KEY,
        ticket_no TEXT NOT NULL UNIQUE,
        team TEXT NOT NULL,
        channel TEXT NOT NULL,
        state TEXT NOT NULL CHECK (state IN ('pending','approved','rejected')),
        created_at TEXT NOT NULL,
        reviewed_at TEXT
    );
CREATE TABLE approval_scope (
        scope_key TEXT PRIMARY KEY,
        role_name TEXT NOT NULL,
        version INTEGER NOT NULL,
        predicate TEXT NOT NULL,
        caliber_desc TEXT NOT NULL,
        approved_by TEXT NOT NULL,
        approved_at TEXT NOT NULL,
        is_current INTEGER NOT NULL CHECK (is_current IN (0,1))
    );
CREATE TABLE approval_scope_history (
        hist_id INTEGER PRIMARY KEY AUTOINCREMENT,
        scope_key TEXT NOT NULL,
        role_name TEXT NOT NULL,
        version INTEGER NOT NULL,
        predicate TEXT NOT NULL,
        caliber_desc TEXT NOT NULL,
        approved_by TEXT NOT NULL,
        approved_at TEXT NOT NULL,
        recorded_at TEXT NOT NULL,
        change_note TEXT
    );
CREATE TABLE sqlite_sequence(name,seq);
CREATE TABLE IF NOT EXISTS "_counts"(
   "table" TEXT PRIMARY KEY,
   count INTEGER DEFAULT 0
);
CREATE TRIGGER "feedback_counts_insert" AFTER INSERT ON "feedback"
BEGIN
    INSERT OR REPLACE INTO "_counts"
    VALUES (
        'feedback',
        COALESCE(
            (SELECT count FROM "_counts" WHERE "table" = 'feedback'),
        0
        ) + 1
    );
END;
CREATE TRIGGER "feedback_counts_delete" AFTER DELETE ON "feedback"
BEGIN
    INSERT OR REPLACE INTO "_counts"
    VALUES (
        'feedback',
        COALESCE(
            (SELECT count FROM "_counts" WHERE "table" = 'feedback'),
        0
        ) - 1
    );
END;
CREATE VIEW v_launch_auditor_feedback AS SELECT id,ticket_no,team,channel,state,reviewed_at FROM feedback WHERE state = 'approved' AND team = '支付组'
/* v_launch_auditor_feedback(id,ticket_no,team,channel,state,reviewed_at) */;
