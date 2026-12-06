BEGIN;
DELETE FROM attachments WHERE (attachments.ticket_id = 1001);
SELECT * FROM intake_emails WHERE (intake_emails.ticket_id = 1001) LIMIT 1;
DELETE FROM intake_emails WHERE (id = 4001);
DELETE FROM ticket_tags WHERE (ticket_id = 1001);
DELETE FROM tickets WHERE (id = 1001);
COMMIT;
