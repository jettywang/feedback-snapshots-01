| Backend | Scenario | buffer_used at park | sender parked | open receivers after revoke | first read | second read | final buffer |
|---------|----------|---------------------|---------------|-----------------------------|------------|-------------|--------------|
| asyncio | parked_send_and_revoke | 1 | 1 | 1 | buffered | queued | 0 |
| trio    | parked_send_and_revoke | 1 | 1 | 1 | buffered | queued | 0 |
| asyncio | waiting_clone_revoked  | 0 | n/a | 1 | item | n/a | 0 |
| trio    | waiting_clone_revoked  | 0 | n/a | 1 | item | n/a | 0 |
| asyncio | revoke_all_releases_sender | 1 | 1 | 0 | n/a | n/a | 1 (sender broken) |
| trio    | revoke_all_releases_sender | 1 | 1 | 0 | n/a | n/a | 1 (sender broken) |
| asyncio | plain_clone_control    | 0 | 0 | 2 | primary:first | clone:second | 0 |
| trio    | plain_clone_control    | 0 | 0 | 2 | primary:first | clone:second | 0 |
