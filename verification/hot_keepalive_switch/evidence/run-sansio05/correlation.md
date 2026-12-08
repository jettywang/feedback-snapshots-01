# WebSocket keepalive hot-switch verification

- result: **PASS**
- scale: `0.5`, duration: `15.555s`, port: `40503`
- server event counts: `{"ping_sent": 42, "policy_updated": 14, "fleet_policy_updated": 3, "pong_received": 34, "pong_timeout": 4, "closed": 8}`
- client event counts: `{"connected": 8, "business_sent": 456, "client_ping_recv": 42, "client_pong_sent": 34, "client_close_recv": 8}`

## Checks

- [x] **healthy_zero_disconnect_before_switch_window_end** — 4 healthy clients stayed online until server shutdown at t=15.56s
- [x] **business_sequence_no_gap** — [{"name": "H0", "sent": 117, "acked": 117, "in_order_complete": true}, {"name": "H1", "sent": 115, "acked": 115, "in_order_complete": true}, {"name": "H2", "sent": 113, "acked": 113, "in_order_complete": true}, {"name": "H3", "sent": 111, "acked": 111, "in_order_complete": true}]
- [x] **healthy_connections_no_pong_timeout** — healthy pong_timeout events=0
- [x] **inflight_pong_applies_new_limit** — in-flight PINGs rescued by the relaxed timeout: 2
- [x] **dead_connections_reclaimed_within_timeout** — [{"name": "D0", "label": "127.0.0.1:35474", "server_timeout": true, "server_closed": true, "client_close_code": 1011, "ping_t": 0.713, "timeout_event_t": 3.721, "reap_delay": 3.008, "effective_timeout": 3.0, "timing_ok": true, "reclaimed": true}, {"name": "D1", "label": "127.0.0.1:35486", "server_timeout": true, "server_closed": true, "client_close_code": 1011, "ping_t": 0.912, "timeout_event_t": 3.915, "reap_delay": 3.003, "effective_timeout": 3.0, "timing_ok": true, "reclaimed": true}, {"name": "L0", "label": "127.0.0.1:42634", "server_timeout": true, "server_closed": true, "client_close_code": 1011, "ping_t": 10.035, "timeout_event_t": 12.286, "reap_delay": 2.252, "effective_timeout": 2.25, "timing_ok": true, "reclaimed": true}, {"name": "L1", "label": "127.0.0.1:42638", "server_timeout": true, "server_closed": true, "client_close_code": 1011, "ping_t": 10.059, "timeout_event_t": 12.311, "reap_delay": 2.251, "effective_timeout": 2.25, "timing_ok": true, "reclaimed": true}]
- [x] **three_adjustments_single_scheduler_each** — [{"stage": "after-relax-1", "t": 1.0, "protocol_tasks": 0, "loop_ka_tasks": 0, "bad": []}, {"stage": "after-adjust-2", "t": 4.5, "protocol_tasks": 0, "loop_ka_tasks": 0, "bad": []}, {"stage": "after-restore-3", "t": 8.04, "protocol_tasks": 0, "loop_ka_tasks": 0, "bad": []}, {"stage": "final", "t": 15.55, "protocol_tasks": 0, "loop_ka_tasks": 0, "bad": []}]
- [x] **policy_propagated_in_process** — adjustments=3 phases_at_first={'interval_wait', 'pong_wait'} final={'ping_interval': 0.5, 'ping_timeout': 2.25}
- [x] **timer_samples_correlated** — samples=565 timer_observations=7562 ka_task_sample_points=0 ka_timer_callback_points=2652
- [x] **client_harness_tasks_clean** — []

## Adjustments

- t=1.00s `relax-1` policy={'ping_interval': 1.25, 'ping_timeout': 3.0} phases={'pong_wait': 4, 'interval_wait': 2} ka_tasks=0
- t=4.50s `adjust-2` policy={'ping_interval': 0.6, 'ping_timeout': 2.0} phases={'pong_wait': 4} ka_tasks=0
- t=8.04s `restore-3` policy={'ping_interval': 0.5, 'ping_timeout': 2.25} phases={'pong_wait': 4} ka_tasks=0

## In-flight PONG rescue (switch #1)

| client | ping t | switch t | old deadline | new deadline | pong t | saved |
|---|---|---|---|---|---|---|
| H1 | 0.835 | 1.004 | 1.835 | 3.835 | 2.336 | True |
| H0 | 0.636 | 1.004 | 1.636 | 3.636 | 2.141 | True |

## Dead connection reclamation

| client | server timeout | client close code | reap delay | effective timeout | timing ok |
|---|---|---|---|---|---|
| D0 | True | 1011 | 3.008 | 3.0 | True |
| D1 | True | 1011 | 3.003 | 3.0 | True |
| L0 | True | 1011 | 2.252 | 2.25 | True |
| L1 | True | 1011 | 2.251 | 2.25 | True |

## Correlation timeline (first 120 rows)

| t | source | connection | event | payload | extra |
|---|---|---|---|---|---|
| 0.134 | client | H0 | connected |  |  |
| 0.209 | client | D0 | connected |  |  |
| 0.334 | client | H1 | connected |  |  |
| 0.41 | client | D1 | connected |  |  |
| 0.534 | client | H2 | connected |  |  |
| 0.636 | server | H0 | ping_sent | bb1f51e0 |  |
| 0.636 | client | H0 | client_ping_recv | bb1f51e0 |  |
| 0.713 | server | D0 | ping_sent | 9c3dcb4c |  |
| 0.713 | client | D0 | client_ping_recv | 9c3dcb4c |  |
| 0.733 | client | H3 | connected |  |  |
| 0.835 | server | H1 | ping_sent | 02b0bc9b |  |
| 0.835 | client | H1 | client_ping_recv | 02b0bc9b |  |
| 0.912 | server | D1 | ping_sent | 66dc9801 |  |
| 0.912 | client | D1 | client_ping_recv | 66dc9801 |  |
| 1.004 | server | D1 | policy_updated |  | interval_changed=True timeout_changed=True |
| 1.004 | server | H1 | policy_updated |  | interval_changed=True timeout_changed=True |
| 1.004 | server | H2 | policy_updated |  | interval_changed=True timeout_changed=True |
| 1.004 | server | H0 | policy_updated |  | interval_changed=True timeout_changed=True |
| 1.004 | server | D0 | policy_updated |  | interval_changed=True timeout_changed=True |
| 1.004 | server | H3 | policy_updated |  | interval_changed=True timeout_changed=True |
| 2.14 | client | H0 | client_pong_sent | bb1f51e0 |  |
| 2.141 | server | H0 | pong_received | bb1f51e0 | 1.505 |
| 2.141 | server | H0 | ping_sent | 02c6a349 |  |
| 2.141 | client | H0 | client_ping_recv | 02c6a349 |  |
| 2.254 | server | H2 | ping_sent | c76f63d4 |  |
| 2.255 | server | H3 | ping_sent | 8c68f5ef |  |
| 2.255 | client | H2 | client_ping_recv | c76f63d4 |  |
| 2.255 | client | H3 | client_ping_recv | 8c68f5ef |  |
| 2.336 | server | H1 | pong_received | 02b0bc9b | 1.501 |
| 2.336 | server | H1 | ping_sent | 174a3918 |  |
| 2.336 | client | H1 | client_pong_sent | 02b0bc9b |  |
| 2.336 | client | H1 | client_ping_recv | 174a3918 |  |
| 3.649 | server | H0 | pong_received | 02c6a349 | 1.508 |
| 3.649 | server | H0 | ping_sent | 2abc08b0 |  |
| 3.649 | client | H0 | client_pong_sent | 02c6a349 |  |
| 3.649 | client | H0 | client_ping_recv | 2abc08b0 |  |
| 3.721 | server | D0 | pong_timeout | 9c3dcb4c |  |
| 3.722 | server | D0 | closed |  |  |
| 3.722 | client | D0 | client_close_recv |  | 1011 |
| 3.759 | server | H2 | pong_received | c76f63d4 | 1.504 |
| 3.759 | server | H3 | pong_received | 8c68f5ef | 1.504 |
| 3.759 | server | H2 | ping_sent | 88a86772 |  |
| 3.759 | server | H3 | ping_sent | c4f14391 |  |
| 3.759 | client | H2 | client_pong_sent | c76f63d4 |  |
| 3.759 | client | H3 | client_pong_sent | 8c68f5ef |  |
| 3.759 | client | H2 | client_ping_recv | 88a86772 |  |
| 3.759 | client | H3 | client_ping_recv | c4f14391 |  |
| 3.839 | server | H1 | pong_received | 174a3918 | 1.503 |
| 3.839 | server | H1 | ping_sent | 120bf29a |  |
| 3.839 | client | H1 | client_pong_sent | 174a3918 |  |
| 3.839 | client | H1 | client_ping_recv | 120bf29a |  |
| 3.915 | server | D1 | pong_timeout | 66dc9801 |  |
| 3.915 | server | D1 | closed |  |  |
| 3.915 | client | D1 | client_close_recv |  | 1011 |
| 4.501 | server | H1 | policy_updated |  | interval_changed=True timeout_changed=True |
| 4.501 | server | H2 | policy_updated |  | interval_changed=True timeout_changed=True |
| 4.501 | server | H0 | policy_updated |  | interval_changed=True timeout_changed=True |
| 4.501 | server | H3 | policy_updated |  | interval_changed=True timeout_changed=True |
| 5.151 | server | H0 | pong_received | 2abc08b0 | 1.502 |
| 5.151 | server | H0 | ping_sent | 990c6ff4 |  |
| 5.151 | client | H0 | client_pong_sent | 2abc08b0 |  |
| 5.151 | client | H0 | client_ping_recv | 990c6ff4 |  |
| 5.26 | server | H2 | pong_received | 88a86772 | 1.501 |
| 5.26 | server | H3 | pong_received | c4f14391 | 1.501 |
| 5.26 | server | H2 | ping_sent | 688c4543 |  |
| 5.26 | server | H3 | ping_sent | 1b2eebed |  |
| 5.26 | client | H2 | client_pong_sent | 88a86772 |  |
| 5.26 | client | H3 | client_pong_sent | c4f14391 |  |
| 5.26 | client | H2 | client_ping_recv | 688c4543 |  |
| 5.26 | client | H3 | client_ping_recv | 1b2eebed |  |
| 5.341 | server | H1 | pong_received | 120bf29a | 1.502 |
| 5.341 | server | H1 | ping_sent | 4cf71418 |  |
| 5.341 | client | H1 | client_pong_sent | 120bf29a |  |
| 5.341 | client | H1 | client_ping_recv | 4cf71418 |  |
| 6.654 | server | H0 | pong_received | 990c6ff4 | 1.503 |
| 6.654 | server | H0 | ping_sent | 64a6d03c |  |
| 6.654 | client | H0 | client_pong_sent | 990c6ff4 |  |
| 6.654 | client | H0 | client_ping_recv | 64a6d03c |  |
| 6.763 | server | H2 | pong_received | 688c4543 | 1.503 |
| 6.763 | client | H2 | client_pong_sent | 688c4543 |  |
| 6.763 | client | H3 | client_pong_sent | 1b2eebed |  |
| 6.764 | server | H3 | pong_received | 1b2eebed | 1.503 |
| 6.764 | server | H2 | ping_sent | 5504656c |  |
| 6.764 | server | H3 | ping_sent | 0006575b |  |
| 6.764 | client | H2 | client_ping_recv | 5504656c |  |
| 6.764 | client | H3 | client_ping_recv | 0006575b |  |
| 6.843 | server | H1 | pong_received | 4cf71418 | 1.502 |
| 6.843 | server | H1 | ping_sent | 5a926508 |  |
| 6.843 | client | H1 | client_pong_sent | 4cf71418 |  |
| 6.843 | client | H1 | client_ping_recv | 5a926508 |  |
| 8.043 | server | H1 | policy_updated |  | interval_changed=True timeout_changed=True |
| 8.044 | server | H2 | policy_updated |  | interval_changed=True timeout_changed=True |
| 8.044 | server | H0 | policy_updated |  | interval_changed=True timeout_changed=True |
| 8.044 | server | H3 | policy_updated |  | interval_changed=True timeout_changed=True |
| 8.155 | server | H0 | pong_received | 64a6d03c | 1.501 |
| 8.155 | client | H0 | client_pong_sent | 64a6d03c |  |
| 8.156 | server | H0 | ping_sent | c8565ca6 |  |
| 8.156 | client | H0 | client_ping_recv | c8565ca6 |  |
| 8.266 | server | H2 | pong_received | 5504656c | 1.503 |
| 8.266 | client | H2 | client_pong_sent | 5504656c |  |
| 8.266 | client | H3 | client_pong_sent | 0006575b |  |
| 8.267 | server | H3 | pong_received | 0006575b | 1.503 |
| 8.267 | server | H2 | ping_sent | e2a56afa |  |
| 8.267 | server | H3 | ping_sent | f521803e |  |
| 8.268 | client | H2 | client_ping_recv | e2a56afa |  |
| 8.268 | client | H3 | client_ping_recv | f521803e |  |
| 8.344 | server | H1 | pong_received | 5a926508 | 1.501 |
| 8.344 | server | H1 | ping_sent | fa479e49 |  |
| 8.344 | client | H1 | client_pong_sent | 5a926508 |  |
| 8.344 | client | H1 | client_ping_recv | fa479e49 |  |
| 9.532 | client | L0 | connected |  |  |
| 9.559 | client | L1 | connected |  |  |
| 9.657 | server | H0 | pong_received | c8565ca6 | 1.501 |
| 9.657 | server | H0 | ping_sent | a4962470 |  |
| 9.657 | client | H0 | client_pong_sent | c8565ca6 |  |
| 9.657 | client | H0 | client_ping_recv | a4962470 |  |
| 9.769 | server | H2 | pong_received | e2a56afa | 1.502 |
| 9.769 | client | H2 | client_pong_sent | e2a56afa |  |
| 9.769 | client | H3 | client_pong_sent | f521803e |  |
| 9.77 | server | H3 | pong_received | f521803e | 1.502 |
