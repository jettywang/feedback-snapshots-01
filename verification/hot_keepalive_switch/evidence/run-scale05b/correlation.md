# WebSocket keepalive hot-switch verification

- result: **PASS**
- scale: `0.5`, duration: `15.519s`, port: `42359`
- server event counts: `{"ping_sent": 32, "policy_updated": 14, "fleet_policy_updated": 3, "pong_received": 26, "pong_timeout": 4, "closed": 8}`
- client event counts: `{"connected": 8, "business_sent": 452, "client_ping_recv": 32, "client_pong_sent": 26, "client_close_recv": 8}`

## Checks

- [x] **healthy_zero_disconnect_before_switch_window_end** — 4 healthy clients stayed online until server shutdown at t=15.52s
- [x] **business_sequence_no_gap** — [{"name": "H0", "sent": 116, "acked": 116, "in_order_complete": true}, {"name": "H1", "sent": 114, "acked": 114, "in_order_complete": true}, {"name": "H2", "sent": 112, "acked": 112, "in_order_complete": true}, {"name": "H3", "sent": 110, "acked": 110, "in_order_complete": true}]
- [x] **healthy_connections_no_pong_timeout** — healthy pong_timeout events=0
- [x] **inflight_pong_applies_new_limit** — in-flight PINGs rescued by the relaxed timeout: 2
- [x] **dead_connections_reclaimed_within_timeout** — [{"name": "D0", "label": "127.0.0.1:49422", "server_timeout": true, "server_closed": true, "client_close_code": 1011, "ping_t": 0.709, "timeout_event_t": 3.71, "reap_delay": 3.001, "effective_timeout": 3.0, "timing_ok": true, "reclaimed": true}, {"name": "D1", "label": "127.0.0.1:49446", "server_timeout": true, "server_closed": true, "client_close_code": 1011, "ping_t": 0.915, "timeout_event_t": 3.917, "reap_delay": 3.001, "effective_timeout": 3.0, "timing_ok": true, "reclaimed": true}, {"name": "L0", "label": "127.0.0.1:54728", "server_timeout": true, "server_closed": true, "client_close_code": 1011, "ping_t": 10.038, "timeout_event_t": 12.29, "reap_delay": 2.252, "effective_timeout": 2.25, "timing_ok": true, "reclaimed": true}, {"name": "L1", "label": "127.0.0.1:54738", "server_timeout": true, "server_closed": true, "client_close_code": 1011, "ping_t": 10.064, "timeout_event_t": 12.315, "reap_delay": 2.251, "effective_timeout": 2.25, "timing_ok": true, "reclaimed": true}]
- [x] **three_adjustments_single_scheduler_each** — [{"stage": "after-relax-1", "t": 1.02, "protocol_tasks": 6, "loop_ka_tasks": 6, "bad": []}, {"stage": "after-adjust-2", "t": 4.54, "protocol_tasks": 4, "loop_ka_tasks": 4, "bad": []}, {"stage": "after-restore-3", "t": 8.05, "protocol_tasks": 4, "loop_ka_tasks": 4, "bad": []}, {"stage": "final", "t": 15.51, "protocol_tasks": 4, "loop_ka_tasks": 4, "bad": []}]
- [x] **policy_propagated_in_process** — adjustments=3 phases_at_first={'interval_wait', 'pong_wait'} final={'ping_interval': 0.5, 'ping_timeout': 2.25}
- [x] **timer_samples_correlated** — samples=542 timer_observations=6650 ka_task_sample_points=2549
- [x] **client_harness_tasks_clean** — []

## Adjustments

- t=1.02s `relax-1` policy={'ping_interval': 1.25, 'ping_timeout': 3.0} phases={'interval_wait': 2, 'pong_wait': 4} ka_tasks=6
- t=4.54s `adjust-2` policy={'ping_interval': 0.6, 'ping_timeout': 2.0} phases={'interval_wait': 2, 'pong_wait': 2} ka_tasks=4
- t=8.05s `restore-3` policy={'ping_interval': 0.5, 'ping_timeout': 2.25} phases={'pong_wait': 4} ka_tasks=4

## In-flight PONG rescue (switch #1)

| client | ping t | switch t | old deadline | new deadline | pong t | saved |
|---|---|---|---|---|---|---|
| H0 | 3.39 | 1.019 | 4.39 | 6.39 | 4.892 | True |
| H1 | 3.59 | 1.019 | 4.59 | 6.59 | 5.096 | True |

## Dead connection reclamation

| client | server timeout | client close code | reap delay | effective timeout | timing ok |
|---|---|---|---|---|---|
| D0 | True | 1011 | 3.001 | 3.0 | True |
| D1 | True | 1011 | 3.001 | 3.0 | True |
| L0 | True | 1011 | 2.252 | 2.25 | True |
| L1 | True | 1011 | 2.251 | 2.25 | True |

## Correlation timeline (first 120 rows)

| t | source | connection | event | payload | extra |
|---|---|---|---|---|---|
| 0.134 | client | H0 | connected |  |  |
| 0.208 | client | D0 | connected |  |  |
| 0.335 | client | H1 | connected |  |  |
| 0.411 | client | D1 | connected |  |  |
| 0.534 | client | H2 | connected |  |  |
| 0.637 | server | H0 | ping_sent | b29484df |  |
| 0.637 | client | H0 | client_ping_recv | b29484df |  |
| 0.709 | server | D0 | ping_sent | 7e188f51 |  |
| 0.71 | client | D0 | client_ping_recv | 7e188f51 |  |
| 0.735 | client | H3 | connected |  |  |
| 0.837 | server | H1 | ping_sent | adfab2b3 |  |
| 0.837 | client | H1 | client_ping_recv | adfab2b3 |  |
| 0.915 | server | D1 | ping_sent | 021172ab |  |
| 0.916 | client | D1 | client_ping_recv | 021172ab |  |
| 1.019 | server | H2 | policy_updated |  | interval_changed=True timeout_changed=True |
| 1.019 | server | D1 | policy_updated |  | interval_changed=True timeout_changed=True |
| 1.019 | server | H3 | policy_updated |  | interval_changed=True timeout_changed=True |
| 1.019 | server | H0 | policy_updated |  | interval_changed=True timeout_changed=True |
| 1.019 | server | H1 | policy_updated |  | interval_changed=True timeout_changed=True |
| 1.019 | server | D0 | policy_updated |  | interval_changed=True timeout_changed=True |
| 2.138 | server | H0 | pong_received |  | 1.502 |
| 2.138 | client | H0 | client_pong_sent | b29484df |  |
| 2.272 | server | H2 | ping_sent | cc482629 |  |
| 2.273 | server | H3 | ping_sent | 3ea7bfc3 |  |
| 2.273 | client | H2 | client_ping_recv | cc482629 |  |
| 2.273 | client | H3 | client_ping_recv | 3ea7bfc3 |  |
| 2.339 | server | H1 | pong_received |  | 1.502 |
| 2.339 | client | H1 | client_pong_sent | adfab2b3 |  |
| 3.39 | server | H0 | ping_sent | c3bfddc5 |  |
| 3.391 | client | H0 | client_ping_recv | c3bfddc5 |  |
| 3.59 | server | H1 | ping_sent | d0358c8a |  |
| 3.59 | client | H1 | client_ping_recv | d0358c8a |  |
| 3.71 | server | D0 | pong_timeout | 7e188f51 | deadline=19549.361653 |
| 3.71 | client | D0 | client_close_recv |  | 1011 |
| 3.711 | server | D0 | closed |  |  |
| 3.774 | server | H2 | pong_received |  | 1.502 |
| 3.774 | server | H3 | pong_received |  | 1.502 |
| 3.774 | client | H2 | client_pong_sent | cc482629 |  |
| 3.774 | client | H3 | client_pong_sent | 3ea7bfc3 |  |
| 3.917 | server | D1 | pong_timeout | 021172ab | deadline=19549.567637 |
| 3.917 | server | D1 | closed |  |  |
| 3.917 | client | D1 | client_close_recv |  | 1011 |
| 4.538 | server | H2 | policy_updated |  | interval_changed=True timeout_changed=True |
| 4.538 | server | H3 | policy_updated |  | interval_changed=True timeout_changed=True |
| 4.538 | server | H0 | policy_updated |  | interval_changed=True timeout_changed=True |
| 4.538 | server | H1 | policy_updated |  | interval_changed=True timeout_changed=True |
| 4.892 | server | H0 | pong_received |  | 1.502 |
| 4.892 | client | H0 | client_pong_sent | c3bfddc5 |  |
| 5.096 | server | H1 | pong_received |  | 1.506 |
| 5.096 | client | H1 | client_pong_sent | d0358c8a |  |
| 5.141 | server | H2 | ping_sent | 08c7a00b |  |
| 5.141 | server | H3 | ping_sent | 0f21a57b |  |
| 5.142 | client | H2 | client_ping_recv | 08c7a00b |  |
| 5.142 | client | H3 | client_ping_recv | 0f21a57b |  |
| 5.497 | server | H0 | ping_sent | 2fe75436 |  |
| 5.498 | client | H0 | client_ping_recv | 2fe75436 |  |
| 5.698 | server | H1 | ping_sent | 404f5972 |  |
| 5.698 | client | H1 | client_ping_recv | 404f5972 |  |
| 6.644 | server | H2 | pong_received |  | 1.503 |
| 6.644 | server | H3 | pong_received |  | 1.502 |
| 6.644 | client | H2 | client_pong_sent | 08c7a00b |  |
| 6.644 | client | H3 | client_pong_sent | 0f21a57b |  |
| 6.998 | client | H0 | client_pong_sent | 2fe75436 |  |
| 6.999 | server | H0 | pong_received |  | 1.501 |
| 7.209 | client | H1 | client_pong_sent | 404f5972 |  |
| 7.21 | server | H1 | pong_received |  | 1.512 |
| 7.246 | server | H2 | ping_sent | 91e9e7b1 |  |
| 7.246 | server | H3 | ping_sent | 51666cb3 |  |
| 7.246 | client | H2 | client_ping_recv | 91e9e7b1 |  |
| 7.247 | client | H3 | client_ping_recv | 51666cb3 |  |
| 7.599 | server | H0 | ping_sent | 6a5ea530 |  |
| 7.599 | client | H0 | client_ping_recv | 6a5ea530 |  |
| 7.813 | server | H1 | ping_sent | 95c9d9d8 |  |
| 7.813 | client | H1 | client_ping_recv | 95c9d9d8 |  |
| 8.046 | server | H2 | policy_updated |  | interval_changed=True timeout_changed=True |
| 8.046 | server | H3 | policy_updated |  | interval_changed=True timeout_changed=True |
| 8.046 | server | H0 | policy_updated |  | interval_changed=True timeout_changed=True |
| 8.046 | server | H1 | policy_updated |  | interval_changed=True timeout_changed=True |
| 8.751 | server | H2 | pong_received |  | 1.506 |
| 8.751 | server | H3 | pong_received |  | 1.505 |
| 8.751 | client | H2 | client_pong_sent | 91e9e7b1 |  |
| 8.751 | client | H3 | client_pong_sent | 51666cb3 |  |
| 9.103 | server | H0 | pong_received |  | 1.504 |
| 9.103 | client | H0 | client_pong_sent | 6a5ea530 |  |
| 9.255 | server | H2 | ping_sent | 66143844 |  |
| 9.255 | server | H3 | ping_sent | 71520e30 |  |
| 9.255 | client | H2 | client_ping_recv | 66143844 |  |
| 9.255 | client | H3 | client_ping_recv | 71520e30 |  |
| 9.314 | server | H1 | pong_received |  | 1.501 |
| 9.314 | client | H1 | client_pong_sent | 95c9d9d8 |  |
| 9.536 | client | L0 | connected |  |  |
| 9.563 | client | L1 | connected |  |  |
| 9.608 | server | H0 | ping_sent | e1b9cb4f |  |
| 9.608 | client | H0 | client_ping_recv | e1b9cb4f |  |
| 9.821 | server | H1 | ping_sent | 8b0ac278 |  |
| 9.821 | client | H1 | client_ping_recv | 8b0ac278 |  |
| 10.038 | server | L0 | ping_sent | 7b628034 |  |
| 10.038 | client | L0 | client_ping_recv | 7b628034 |  |
| 10.064 | server | L1 | ping_sent | f33bf51e |  |
| 10.064 | client | L1 | client_ping_recv | f33bf51e |  |
| 10.762 | client | H2 | client_pong_sent | 66143844 |  |
| 10.763 | server | H2 | pong_received |  | 1.508 |
| 10.763 | client | H3 | client_pong_sent | 71520e30 |  |
| 10.764 | server | H3 | pong_received |  | 1.508 |
| 11.115 | server | H0 | pong_received |  | 1.507 |
| 11.115 | client | H0 | client_pong_sent | e1b9cb4f |  |
| 11.265 | server | H2 | ping_sent | dedeede5 |  |
| 11.265 | server | H3 | ping_sent | 98747f78 |  |
| 11.265 | client | H2 | client_ping_recv | dedeede5 |  |
| 11.265 | client | H3 | client_ping_recv | 98747f78 |  |
| 11.323 | server | H1 | pong_received |  | 1.502 |
| 11.323 | client | H1 | client_pong_sent | 8b0ac278 |  |
| 11.617 | server | H0 | ping_sent | 2d8966b4 |  |
| 11.617 | client | H0 | client_ping_recv | 2d8966b4 |  |
| 11.825 | server | H1 | ping_sent | ed55e08f |  |
| 11.825 | client | H1 | client_ping_recv | ed55e08f |  |
| 12.29 | server | L0 | pong_timeout | 7b628034 | deadline=19557.940559 |
| 12.29 | client | L0 | client_close_recv |  | 1011 |
| 12.291 | server | L0 | closed |  |  |
| 12.315 | server | L1 | pong_timeout | f33bf51e | deadline=19557.966242 |
