# WebSocket keepalive hot-switch verification

- result: **PASS**
- scale: `1.0`, duration: `31.049s`, port: `33901`
- server event counts: `{"ping_sent": 32, "policy_updated": 14, "fleet_policy_updated": 3, "pong_received": 26, "pong_timeout": 4, "closed": 8}`
- client event counts: `{"connected": 8, "business_sent": 456, "client_ping_recv": 32, "client_pong_sent": 26, "client_close_recv": 8}`

## Checks

- [x] **healthy_zero_disconnect_before_switch_window_end** — 4 healthy clients stayed online until server shutdown at t=31.05s
- [x] **business_sequence_no_gap** — [{"name": "H0", "sent": 117, "acked": 117, "in_order_complete": true}, {"name": "H1", "sent": 115, "acked": 115, "in_order_complete": true}, {"name": "H2", "sent": 113, "acked": 113, "in_order_complete": true}, {"name": "H3", "sent": 111, "acked": 111, "in_order_complete": true}]
- [x] **healthy_connections_no_pong_timeout** — healthy pong_timeout events=0
- [x] **inflight_pong_applies_new_limit** — in-flight PINGs rescued by the relaxed timeout: 2
- [x] **dead_connections_reclaimed_within_timeout** — [{"name": "D0", "label": "127.0.0.1:42268", "server_timeout": true, "server_closed": true, "client_close_code": 1011, "ping_t": 1.453, "timeout_event_t": 7.454, "reap_delay": 6.002, "effective_timeout": 6.0, "timing_ok": true, "reclaimed": true}, {"name": "D1", "label": "127.0.0.1:42294", "server_timeout": true, "server_closed": true, "client_close_code": 1011, "ping_t": 1.855, "timeout_event_t": 7.857, "reap_delay": 6.001, "effective_timeout": 6.0, "timing_ok": true, "reclaimed": true}, {"name": "L0", "label": "127.0.0.1:55054", "server_timeout": true, "server_closed": true, "client_close_code": 1011, "ping_t": 20.035, "timeout_event_t": 24.537, "reap_delay": 4.502, "effective_timeout": 4.5, "timing_ok": true, "reclaimed": true}, {"name": "L1", "label": "127.0.0.1:55070", "server_timeout": true, "server_closed": true, "client_close_code": 1011, "ping_t": 20.088, "timeout_event_t": 24.589, "reap_delay": 4.501, "effective_timeout": 4.5, "timing_ok": true, "reclaimed": true}]
- [x] **three_adjustments_single_scheduler_each** — [{"stage": "after-relax-1", "t": 2.0, "protocol_tasks": 6, "loop_ka_tasks": 6, "bad": []}, {"stage": "after-adjust-2", "t": 9.03, "protocol_tasks": 4, "loop_ka_tasks": 4, "bad": []}, {"stage": "after-restore-3", "t": 16.05, "protocol_tasks": 4, "loop_ka_tasks": 4, "bad": []}, {"stage": "final", "t": 31.05, "protocol_tasks": 4, "loop_ka_tasks": 4, "bad": []}]
- [x] **policy_propagated_in_process** — adjustments=3 phases_at_first={'interval_wait', 'pong_wait'} final={'ping_interval': 1.0, 'ping_timeout': 4.5}
- [x] **timer_samples_correlated** — samples=573 timer_observations=7078 ka_task_sample_points=2694
- [x] **client_harness_tasks_clean** — []

## Adjustments

- t=2.00s `relax-1` policy={'ping_interval': 2.5, 'ping_timeout': 6.0} phases={'interval_wait': 2, 'pong_wait': 4} ka_tasks=6
- t=9.03s `adjust-2` policy={'ping_interval': 1.2, 'ping_timeout': 4.0} phases={'interval_wait': 2, 'pong_wait': 2} ka_tasks=4
- t=16.05s `restore-3` policy={'ping_interval': 1.0, 'ping_timeout': 4.5} phases={'pong_wait': 4} ka_tasks=4

## In-flight PONG rescue (switch #1)

| client | ping t | switch t | old deadline | new deadline | pong t | saved |
|---|---|---|---|---|---|---|
| H0 | 1.299 | 2.0 | 3.299 | 7.299 | 4.312 | True |
| H1 | 1.696 | 2.0 | 3.696 | 7.696 | 4.715 | True |

## Dead connection reclamation

| client | server timeout | client close code | reap delay | effective timeout | timing ok |
|---|---|---|---|---|---|
| D0 | True | 1011 | 6.002 | 6.0 | True |
| D1 | True | 1011 | 6.001 | 6.0 | True |
| L0 | True | 1011 | 4.502 | 4.5 | True |
| L1 | True | 1011 | 4.501 | 4.5 | True |

## Correlation timeline (first 120 rows)

| t | source | connection | event | payload | extra |
|---|---|---|---|---|---|
| 0.292 | client | H0 | connected |  |  |
| 0.451 | client | D0 | connected |  |  |
| 0.691 | client | H1 | connected |  |  |
| 0.852 | client | D1 | connected |  |  |
| 1.11 | client | H2 | connected |  |  |
| 1.299 | server | H0 | ping_sent | 165ead38 |  |
| 1.301 | client | H0 | client_ping_recv | 165ead38 |  |
| 1.453 | server | D0 | ping_sent | 22b53c9d |  |
| 1.455 | client | D0 | client_ping_recv | 22b53c9d |  |
| 1.5 | client | H3 | connected |  |  |
| 1.696 | server | H1 | ping_sent | 490c7770 |  |
| 1.698 | client | H1 | client_ping_recv | 490c7770 |  |
| 1.855 | server | D1 | ping_sent | 8c22a380 |  |
| 1.856 | client | D1 | client_ping_recv | 8c22a380 |  |
| 2.0 | server | H2 | policy_updated |  | interval_changed=True timeout_changed=True |
| 2.0 | server | D1 | policy_updated |  | interval_changed=True timeout_changed=True |
| 2.0 | server | H0 | policy_updated |  | interval_changed=True timeout_changed=True |
| 2.0 | server | D0 | policy_updated |  | interval_changed=True timeout_changed=True |
| 2.0 | server | H3 | policy_updated |  | interval_changed=True timeout_changed=True |
| 2.0 | server | H1 | policy_updated |  | interval_changed=True timeout_changed=True |
| 4.309 | client | H0 | client_pong_sent | 165ead38 |  |
| 4.312 | server | H0 | pong_received |  | 3.012 |
| 4.504 | server | H2 | ping_sent | df4be111 |  |
| 4.504 | server | H3 | ping_sent | a7a62ff3 |  |
| 4.507 | client | H2 | client_ping_recv | df4be111 |  |
| 4.507 | client | H3 | client_ping_recv | a7a62ff3 |  |
| 4.709 | client | H1 | client_pong_sent | 490c7770 |  |
| 4.715 | server | H1 | pong_received |  | 3.016 |
| 6.815 | server | H0 | ping_sent | fd3bf117 |  |
| 6.815 | client | H0 | client_ping_recv | fd3bf117 |  |
| 7.217 | server | H1 | ping_sent | e0d40c28 |  |
| 7.218 | client | H1 | client_ping_recv | e0d40c28 |  |
| 7.454 | server | D0 | pong_timeout | 22b53c9d | deadline=20071.697143 |
| 7.456 | client | D0 | client_close_recv |  | 1011 |
| 7.457 | server | D0 | closed |  |  |
| 7.509 | client | H2 | client_pong_sent | df4be111 |  |
| 7.509 | client | H3 | client_pong_sent | a7a62ff3 |  |
| 7.51 | server | H2 | pong_received |  | 3.006 |
| 7.51 | server | H3 | pong_received |  | 3.005 |
| 7.857 | server | D1 | pong_timeout | 8c22a380 | deadline=20072.099833 |
| 7.858 | client | D1 | client_close_recv |  | 1011 |
| 7.859 | server | D1 | closed |  |  |
| 9.029 | server | H2 | policy_updated |  | interval_changed=True timeout_changed=True |
| 9.029 | server | H0 | policy_updated |  | interval_changed=True timeout_changed=True |
| 9.029 | server | H3 | policy_updated |  | interval_changed=True timeout_changed=True |
| 9.029 | server | H1 | policy_updated |  | interval_changed=True timeout_changed=True |
| 9.823 | client | H0 | client_pong_sent | fd3bf117 |  |
| 9.824 | server | H0 | pong_received |  | 3.009 |
| 10.23 | server | H2 | ping_sent | eb005d62 |  |
| 10.23 | client | H1 | client_pong_sent | e0d40c28 |  |
| 10.231 | server | H3 | ping_sent | 49868c9e |  |
| 10.231 | client | H2 | client_ping_recv | eb005d62 |  |
| 10.231 | client | H3 | client_ping_recv | 49868c9e |  |
| 10.232 | server | H1 | pong_received |  | 3.014 |
| 11.026 | server | H0 | ping_sent | 051fd812 |  |
| 11.027 | client | H0 | client_ping_recv | 051fd812 |  |
| 11.434 | server | H1 | ping_sent | bc0b3519 |  |
| 11.435 | client | H1 | client_ping_recv | bc0b3519 |  |
| 13.238 | client | H2 | client_pong_sent | eb005d62 |  |
| 13.238 | client | H3 | client_pong_sent | 49868c9e |  |
| 13.239 | server | H2 | pong_received |  | 3.008 |
| 13.239 | server | H3 | pong_received |  | 3.008 |
| 14.038 | client | H0 | client_pong_sent | 051fd812 |  |
| 14.039 | server | H0 | pong_received |  | 3.013 |
| 14.441 | client | H1 | client_pong_sent | bc0b3519 |  |
| 14.442 | server | H2 | ping_sent | f8aeccf0 |  |
| 14.442 | server | H3 | ping_sent | ddb5637b |  |
| 14.442 | client | H2 | client_ping_recv | f8aeccf0 |  |
| 14.442 | client | H3 | client_ping_recv | ddb5637b |  |
| 14.443 | server | H1 | pong_received |  | 3.008 |
| 15.241 | server | H0 | ping_sent | 4230876d |  |
| 15.241 | client | H0 | client_ping_recv | 4230876d |  |
| 15.646 | server | H1 | ping_sent | c0b43730 |  |
| 15.646 | client | H1 | client_ping_recv | c0b43730 |  |
| 16.05 | server | H2 | policy_updated |  | interval_changed=True timeout_changed=True |
| 16.05 | server | H0 | policy_updated |  | interval_changed=True timeout_changed=True |
| 16.05 | server | H3 | policy_updated |  | interval_changed=True timeout_changed=True |
| 16.05 | server | H1 | policy_updated |  | interval_changed=True timeout_changed=True |
| 17.452 | client | H2 | client_pong_sent | f8aeccf0 |  |
| 17.452 | client | H3 | client_pong_sent | ddb5637b |  |
| 17.454 | server | H2 | pong_received |  | 3.011 |
| 17.454 | server | H3 | pong_received |  | 3.011 |
| 18.247 | client | H0 | client_pong_sent | 4230876d |  |
| 18.249 | server | H0 | pong_received |  | 3.007 |
| 18.456 | server | H2 | ping_sent | 67323f77 |  |
| 18.457 | server | H3 | ping_sent | 57bef1cd |  |
| 18.457 | client | H2 | client_ping_recv | 67323f77 |  |
| 18.457 | client | H3 | client_ping_recv | 57bef1cd |  |
| 18.648 | client | H1 | client_pong_sent | c0b43730 |  |
| 18.649 | server | H1 | pong_received |  | 3.003 |
| 19.034 | client | L0 | connected |  |  |
| 19.086 | client | L1 | connected |  |  |
| 19.251 | server | H0 | ping_sent | 253f9aa4 |  |
| 19.251 | client | H0 | client_ping_recv | 253f9aa4 |  |
| 19.651 | server | H1 | ping_sent | ae783d43 |  |
| 19.651 | client | H1 | client_ping_recv | ae783d43 |  |
| 20.035 | server | L0 | ping_sent | 4260990e |  |
| 20.036 | client | L0 | client_ping_recv | 4260990e |  |
| 20.088 | server | L1 | ping_sent | a01eb9ce |  |
| 20.088 | client | L1 | client_ping_recv | a01eb9ce |  |
| 21.459 | client | H2 | client_pong_sent | 67323f77 |  |
| 21.46 | client | H3 | client_pong_sent | 57bef1cd |  |
| 21.461 | server | H2 | pong_received |  | 3.004 |
| 21.461 | server | H3 | pong_received |  | 3.004 |
| 22.253 | client | H0 | client_pong_sent | 253f9aa4 |  |
| 22.254 | server | H0 | pong_received |  | 3.003 |
| 22.462 | server | H2 | ping_sent | 738473af |  |
| 22.462 | server | H3 | ping_sent | a398d182 |  |
| 22.462 | client | H2 | client_ping_recv | 738473af |  |
| 22.462 | client | H3 | client_ping_recv | a398d182 |  |
| 22.656 | client | H1 | client_pong_sent | ae783d43 |  |
| 22.657 | server | H1 | pong_received |  | 3.006 |
| 23.259 | server | H0 | ping_sent | 0dcd199f |  |
| 23.259 | client | H0 | client_ping_recv | 0dcd199f |  |
| 23.659 | server | H1 | ping_sent | fb1d4efa |  |
| 23.659 | client | H1 | client_ping_recv | fb1d4efa |  |
| 24.537 | server | L0 | pong_timeout | 4260990e | deadline=20088.779851 |
| 24.538 | client | L0 | client_close_recv |  | 1011 |
| 24.539 | server | L0 | closed |  |  |
| 24.589 | server | L1 | pong_timeout | a01eb9ce | deadline=20088.832348 |
