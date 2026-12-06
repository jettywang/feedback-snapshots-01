BEGIN;
DELETE FROM ticket_tags WHERE (ticket_id = 1001);
DELETE FROM tickets WHERE (id = 1001);
COMMIT;
