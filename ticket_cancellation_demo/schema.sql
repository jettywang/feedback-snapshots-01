-- 工单注销场景的固定本地样本（SQLite 方言）
-- 关系语义：
--   attachments.ticket_id      -> tickets.id   独占附件（一票一属，注销可清理）
--   ticket_tags (ticket_id,tag_id)             工单与标签的共用关系表（多票共用标签）
--   intake_emails.ticket_id    -> tickets.id   独占来件，many_to_one :destroy，走 after_destroy
--   cancellation_receipts                     保全/审计回执（独立事务写入，回滚也留痕）

PRAGMA foreign_keys = ON;

CREATE TABLE tickets (
  id integer PRIMARY KEY,
  subject text NOT NULL,
  status text NOT NULL
);

CREATE TABLE attachments (
  id integer PRIMARY KEY,
  ticket_id integer NOT NULL REFERENCES tickets(id),
  filename text NOT NULL
);

CREATE TABLE tags (
  id integer PRIMARY KEY,
  name text NOT NULL UNIQUE
);

CREATE TABLE ticket_tags (
  ticket_id integer NOT NULL REFERENCES tickets(id),
  tag_id integer NOT NULL REFERENCES tags(id),
  PRIMARY KEY (ticket_id, tag_id)
);

CREATE TABLE intake_emails (
  id integer PRIMARY KEY,
  ticket_id integer NOT NULL REFERENCES tickets(id),
  message_id text NOT NULL
);

CREATE TABLE cancellation_receipts (
  id integer PRIMARY KEY,
  ticket_id integer NOT NULL,
  idempotency_key text NOT NULL UNIQUE,
  approved_actions text NOT NULL,
  hook_order text,
  sql_stream text,
  state text NOT NULL,
  note text,
  created_at text NOT NULL
);

-- 固定样本：T-1001 将被注销；T-1002 作为对照，继续使用同一标签
INSERT INTO tickets (id, subject, status) VALUES
  (1001, '打印机无法连接', 'open'),
  (1002, '报销单咨询',     'open');

-- T-1001 的独占附件两份
INSERT INTO attachments (id, ticket_id, filename) VALUES
  (2001, 1001, 'printer-log.txt'),
  (2002, 1001, 'screenshot.png');

-- 标签：t:urgent 由两张工单共用；t:vip 仅 T-1001 使用
INSERT INTO tags (id, name) VALUES
  (3001, 'urgent'),
  (3002, 'vip');

INSERT INTO ticket_tags (ticket_id, tag_id) VALUES
  (1001, 3001),
  (1001, 3002),
  (1002, 3001);

-- T-1001 的独占来件（after_destroy 依赖对象）
INSERT INTO intake_emails (id, ticket_id, message_id) VALUES
  (4001, 1001, '<msg-1001@mailer>');
