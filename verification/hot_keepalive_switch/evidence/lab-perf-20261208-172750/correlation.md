# WebSocket keepalive hot-switch verification

- result: **PASS**
- scale: `1.0`, duration: `31.069s`, port: `42471`
- server event counts: `{"ping_sent": 32, "policy_updated": 14, "fleet_policy_updated": 3, "pong_received": 26, "pong_timeout": 4, "closed": 8}`
- client event counts: `{"connected": 8, "business_sent": 456, "client_ping_recv": 32, "client_pong_sent": 26, "client_close_recv": 8}`

## Checks

- [x] **healthy_zero_disconnect_before_switch_window_end** — 4 healthy clients stayed online until server shutdown at t=31.07s
- [x] **business_sequence_no_gap** — [{"name": "H0", "sent": 117, "acked": 117, "in_order_complete": true}, {"name": "H1", "sent": 115, "acked": 115, "in_order_complete": true}, {"name": "H2", "sent": 113, "acked": 113, "in_order_complete": true}, {"name": "H3", "sent": 111, "acked": 111, "in_order_complete": true}]
- [x] **healthy_connections_no_pong_timeout** — healthy pong_timeout events=0
- [x] **inflight_pong_applies_new_limit** — in-flight PINGs rescued by the relaxed timeout: 2
- [x] **dead_connections_reclaimed_within_timeout** — [{"name": "D0", "label": "127.0.0.1:44758", "server_timeout": true, "server_closed": true, "client_close_code": 1011, "ping_t": 1.392, "timeout_event_t": 7.394, "reap_delay": 6.002, "effective_timeout": 6.0, "timing_ok": true, "reclaimed": true}, {"name": "D1", "label": "127.0.0.1:44776", "server_timeout": true, "server_closed": true, "client_close_code": 1011, "ping_t": 1.8, "timeout_event_t": 7.801, "reap_delay": 6.001, "effective_timeout": 6.0, "timing_ok": true, "reclaimed": true}, {"name": "L0", "label": "127.0.0.1:36702", "server_timeout": true, "server_closed": true, "client_close_code": 1011, "ping_t": 20.038, "timeout_event_t": 24.538, "reap_delay": 4.5, "effective_timeout": 4.5, "timing_ok": true, "reclaimed": true}, {"name": "L1", "label": "127.0.0.1:36714", "server_timeout": true, "server_closed": true, "client_close_code": 1011, "ping_t": 20.093, "timeout_event_t": 24.595, "reap_delay": 4.502, "effective_timeout": 4.5, "timing_ok": true, "reclaimed": true}]
- [x] **three_adjustments_single_scheduler_each** — [{"stage": "after-relax-1", "t": 2.03, "protocol_tasks": 6, "loop_ka_tasks": 6, "bad": []}, {"stage": "after-adjust-2", "t": 9.01, "protocol_tasks": 4, "loop_ka_tasks": 4, "bad": []}, {"stage": "after-restore-3", "t": 16.01, "protocol_tasks": 4, "loop_ka_tasks": 4, "bad": []}, {"stage": "final", "t": 31.04, "protocol_tasks": 4, "loop_ka_tasks": 4, "bad": []}]
- [x] **policy_propagated_in_process** — adjustments=3 phases_at_first={'interval_wait', 'pong_wait'} final={'ping_interval': 1.0, 'ping_timeout': 4.5}
- [x] **timer_samples_correlated** — samples=587 timer_observations=7246 ka_task_sample_points=2755
- [x] **client_harness_tasks_clean** — []

## Adjustments

- t=2.03s `relax-1` policy={'ping_interval': 2.5, 'ping_timeout': 6.0} phases={'interval_wait': 2, 'pong_wait': 4} ka_tasks=6
- t=9.01s `adjust-2` policy={'ping_interval': 1.2, 'ping_timeout': 4.0} phases={'interval_wait': 2, 'pong_wait': 2} ka_tasks=4
- t=16.01s `restore-3` policy={'ping_interval': 1.0, 'ping_timeout': 4.5} phases={'pong_wait': 4} ka_tasks=4

## In-flight PONG rescue (switch #1)

| client | ping t | switch t | old deadline | new deadline | pong t | saved |
|---|---|---|---|---|---|---|
| H0 | 1.247 | 2.029 | 3.247 | 7.247 | 4.251 | True |
| H1 | 1.643 | 2.029 | 3.643 | 7.643 | 4.645 | True |

## Dead connection reclamation

| client | server timeout | client close code | reap delay | effective timeout | timing ok |
|---|---|---|---|---|---|
| D0 | True | 1011 | 6.002 | 6.0 | True |
| D1 | True | 1011 | 6.001 | 6.0 | True |
| L0 | True | 1011 | 4.5 | 4.5 | True |
| L1 | True | 1011 | 4.502 | 4.5 | True |

## Correlation timeline (first 120 rows)

| t | source | connection | event | payload | extra |
|---|---|---|---|---|---|
| 0.239 | client | H0 | connected |  |  |
| 0.388 | client | D0 | connected |  |  |
| 0.638 | client | H1 | connected |  |  |
| 0.789 | client | D1 | connected |  |  |
| 1.043 | client | H2 | connected |  |  |
| 1.247 | server | H0 | ping_sent | a83817d5 |  |
| 1.247 | client | H0 | client_ping_recv | a83817d5 |  |
| 1.392 | server | D0 | ping_sent | dc74b18d |  |
| 1.392 | client | D0 | client_ping_recv | dc74b18d |  |
| 1.44 | client | H3 | connected |  |  |
| 1.643 | server | H1 | ping_sent | 6b58248c |  |
| 1.643 | client | H1 | client_ping_recv | 6b58248c |  |
| 1.8 | server | D1 | ping_sent | 4c9edaed |  |
| 1.8 | client | D1 | client_ping_recv | 4c9edaed |  |
| 2.029 | server | H2 | policy_updated |  | interval_changed=True timeout_changed=True |
| 2.029 | server | D1 | policy_updated |  | interval_changed=True timeout_changed=True |
| 2.029 | server | H0 | policy_updated |  | interval_changed=True timeout_changed=True |
| 2.029 | server | D0 | policy_updated |  | interval_changed=True timeout_changed=True |
| 2.029 | server | H3 | policy_updated |  | interval_changed=True timeout_changed=True |
| 2.029 | server | H1 | policy_updated |  | interval_changed=True timeout_changed=True |
| 4.25 | client | H0 | client_pong_sent | a83817d5 |  |
| 4.251 | server | H0 | pong_received |  | 3.004 |
| 4.537 | server | H2 | ping_sent | 48f44002 |  |
| 4.537 | server | H3 | ping_sent | 10e14728 |  |
| 4.537 | client | H2 | client_ping_recv | 48f44002 |  |
| 4.537 | client | H3 | client_ping_recv | 10e14728 |  |
| 4.644 | client | H1 | client_pong_sent | 6b58248c |  |
| 4.645 | server | H1 | pong_received |  | 3.002 |
| 6.754 | server | H0 | ping_sent | 2075c4c2 |  |
| 6.754 | client | H0 | client_ping_recv | 2075c4c2 |  |
| 7.145 | server | H1 | ping_sent | 4c1af8b4 |  |
| 7.146 | client | H1 | client_ping_recv | 4c1af8b4 |  |
| 7.394 | server | D0 | pong_timeout | dc74b18d | deadline=20398.938726 |
| 7.394 | server | D0 | closed |  |  |
| 7.394 | client | D0 | client_close_recv |  | 1011 |
| 7.541 | client | H2 | client_pong_sent | 48f44002 |  |
| 7.541 | client | H3 | client_pong_sent | 10e14728 |  |
| 7.542 | server | H2 | pong_received |  | 3.005 |
| 7.542 | server | H3 | pong_received |  | 3.004 |
| 7.801 | server | D1 | pong_timeout | 4c9edaed | deadline=20399.346276 |
| 7.801 | server | D1 | closed |  |  |
| 7.801 | client | D1 | client_close_recv |  | 1011 |
| 9.013 | server | H2 | policy_updated |  | interval_changed=True timeout_changed=True |
| 9.013 | server | H0 | policy_updated |  | interval_changed=True timeout_changed=True |
| 9.013 | server | H3 | policy_updated |  | interval_changed=True timeout_changed=True |
| 9.013 | server | H1 | policy_updated |  | interval_changed=True timeout_changed=True |
| 9.757 | server | H0 | pong_received |  | 3.003 |
| 9.757 | client | H0 | client_pong_sent | 2075c4c2 |  |
| 10.146 | server | H1 | pong_received |  | 3.001 |
| 10.146 | client | H1 | client_pong_sent | 4c1af8b4 |  |
| 10.224 | server | H2 | ping_sent | a8a20abe |  |
| 10.224 | server | H3 | ping_sent | 485c1536 |  |
| 10.224 | client | H2 | client_ping_recv | a8a20abe |  |
| 10.224 | client | H3 | client_ping_recv | 485c1536 |  |
| 10.958 | server | H0 | ping_sent | 69cd50ba |  |
| 10.958 | client | H0 | client_ping_recv | 69cd50ba |  |
| 11.346 | server | H1 | ping_sent | c2bd4f21 |  |
| 11.346 | client | H1 | client_ping_recv | c2bd4f21 |  |
| 13.225 | server | H2 | pong_received |  | 3.001 |
| 13.225 | server | H3 | pong_received |  | 3.001 |
| 13.225 | client | H2 | client_pong_sent | a8a20abe |  |
| 13.225 | client | H3 | client_pong_sent | 485c1536 |  |
| 13.958 | server | H0 | pong_received |  | 3.0 |
| 13.958 | client | H0 | client_pong_sent | 69cd50ba |  |
| 14.348 | server | H1 | pong_received |  | 3.001 |
| 14.348 | client | H1 | client_pong_sent | c2bd4f21 |  |
| 14.425 | server | H2 | ping_sent | 85e2c654 |  |
| 14.425 | server | H3 | ping_sent | 1262e78a |  |
| 14.425 | client | H2 | client_ping_recv | 85e2c654 |  |
| 14.425 | client | H3 | client_ping_recv | 1262e78a |  |
| 15.163 | server | H0 | ping_sent | 6be60e9b |  |
| 15.163 | client | H0 | client_ping_recv | 6be60e9b |  |
| 15.55 | server | H1 | ping_sent | 520eee48 |  |
| 15.55 | client | H1 | client_ping_recv | 520eee48 |  |
| 16.005 | server | H2 | policy_updated |  | interval_changed=True timeout_changed=True |
| 16.005 | server | H0 | policy_updated |  | interval_changed=True timeout_changed=True |
| 16.005 | server | H3 | policy_updated |  | interval_changed=True timeout_changed=True |
| 16.005 | server | H1 | policy_updated |  | interval_changed=True timeout_changed=True |
| 17.434 | server | H2 | pong_received |  | 3.009 |
| 17.434 | server | H3 | pong_received |  | 3.009 |
| 17.434 | client | H2 | client_pong_sent | 85e2c654 |  |
| 17.434 | client | H3 | client_pong_sent | 1262e78a |  |
| 18.164 | server | H0 | pong_received |  | 3.002 |
| 18.164 | client | H0 | client_pong_sent | 6be60e9b |  |
| 18.437 | server | H2 | ping_sent | e879c47a |  |
| 18.437 | server | H3 | ping_sent | a4f95772 |  |
| 18.437 | client | H2 | client_ping_recv | e879c47a |  |
| 18.438 | client | H3 | client_ping_recv | a4f95772 |  |
| 18.557 | server | H1 | pong_received |  | 3.007 |
| 18.557 | client | H1 | client_pong_sent | 520eee48 |  |
| 19.032 | client | L0 | connected |  |  |
| 19.086 | client | L1 | connected |  |  |
| 19.171 | server | H0 | ping_sent | a5611de1 |  |
| 19.171 | client | H0 | client_ping_recv | a5611de1 |  |
| 19.56 | server | H1 | ping_sent | 474a628c |  |
| 19.56 | client | H1 | client_ping_recv | 474a628c |  |
| 20.038 | server | L0 | ping_sent | 6fc4447a |  |
| 20.038 | client | L0 | client_ping_recv | 6fc4447a |  |
| 20.093 | server | L1 | ping_sent | b6e3561e |  |
| 20.093 | client | L1 | client_ping_recv | b6e3561e |  |
| 21.442 | server | H2 | pong_received |  | 3.005 |
| 21.442 | server | H3 | pong_received |  | 3.005 |
| 21.442 | client | H2 | client_pong_sent | e879c47a |  |
| 21.442 | client | H3 | client_pong_sent | a4f95772 |  |
| 22.173 | client | H0 | client_pong_sent | a5611de1 |  |
| 22.174 | server | H0 | pong_received |  | 3.003 |
| 22.442 | server | H2 | ping_sent | a6ee3a90 |  |
| 22.442 | server | H3 | ping_sent | e046b788 |  |
| 22.443 | client | H2 | client_ping_recv | a6ee3a90 |  |
| 22.443 | client | H3 | client_ping_recv | e046b788 |  |
| 22.566 | server | H1 | pong_received |  | 3.007 |
| 22.566 | client | H1 | client_pong_sent | 474a628c |  |
| 23.174 | server | H0 | ping_sent | af22db5c |  |
| 23.174 | client | H0 | client_ping_recv | af22db5c |  |
| 23.57 | server | H1 | ping_sent | bc75a695 |  |
| 23.57 | client | H1 | client_ping_recv | bc75a695 |  |
| 24.538 | server | L0 | pong_timeout | 6fc4447a | deadline=20416.084684 |
| 24.538 | server | L0 | closed |  |  |
| 24.538 | client | L0 | client_close_recv |  | 1011 |
| 24.595 | server | L1 | pong_timeout | b6e3561e | deadline=20416.139568 |
