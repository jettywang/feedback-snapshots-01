# Adapter upgrade rehearsal

Offline comparison of `Generic adapter baseline (v1)` (generic-v1) against `Vendor handler pack (v2)` (vendor-pack-v2). No device connection is opened; requests are captured from real manager operations against an in-memory session.

## Summary

| Decision | Operations |
| --- | ---: |
| Re-approve before rollout | 21 |
| Blocked by device capability gap | 23 |
| Not offered by adapter | 0 |
| Keep old approval | 95 |

## Device samples

| Sample | v1 handler | v2 handler | Handler changed | Old approval | Re-approve | Blocked | Not offered |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: |
| Juniper MX / Junos | DefaultDeviceHandler | JunosDeviceHandler | yes | 11 | 6 | 0 | 0 |
| Nokia SR OS | DefaultDeviceHandler | SrosDeviceHandler | yes | 13 | 2 | 0 | 0 |
| Nokia SR OS (private candidate) | DefaultDeviceHandler | SrosDeviceHandler | yes | 13 | 2 | 0 | 0 |
| Alcatel-Lucent SR | DefaultDeviceHandler | AluDeviceHandler | yes | 10 | 3 | 3 | 0 |
| Cisco Nexus | DefaultDeviceHandler | NexusDeviceHandler | yes | 10 | 1 | 3 | 0 |
| Cisco CSR1000v (IOS-XE handler) | DefaultDeviceHandler | IosxeDeviceHandler | yes | 11 | 1 | 2 | 0 |
| Juniper MX without :candidate | DefaultDeviceHandler | JunosDeviceHandler | yes | 8 | 4 | 5 | 0 |
| Nokia SR OS without YANG 1.1 action support | DefaultDeviceHandler | SrosDeviceHandler | yes | 10 | 0 | 5 | 0 |
| Alcatel-Lucent SR without writable-running | DefaultDeviceHandler | AluDeviceHandler | yes | 9 | 2 | 5 | 0 |

## Re-approve before rollout

| Sample | Operation ID | Manager method | v1 request | v2 request | v2 scope | Why |
| --- | --- | --- | --- | --- | --- | --- |
| Alcatel-Lucent SR | `alu-get-configuration` | `get_configuration` | - | get-config (read) | config-read; datastores=running | New read path in v2: no v1 approval exists, so grant it explicitly. |
| Alcatel-Lucent SR | `alu-load-configuration` | `load_configuration` | - | edit-config (config-write) | config-write; datastores=running | New manager method/argument in v2; it has no v1 approval to grandfather. |
| Alcatel-Lucent SR | `alu-show-cli` | `show_cli` | - | get (read) | state-read | New read path in v2: no v1 approval exists, so grant it explicitly. |
| Alcatel-Lucent SR without writable-running | `alu-get-configuration` | `get_configuration` | - | get-config (read) | config-read; datastores=running | New read path in v2: no v1 approval exists, so grant it explicitly. |
| Alcatel-Lucent SR without writable-running | `alu-show-cli` | `show_cli` | - | get (read) | state-read | New read path in v2: no v1 approval exists, so grant it explicitly. |
| Cisco CSR1000v (IOS-XE handler) | `iosxe-save-config` | `save_config` | - | {http://cisco.com/yang/cisco-ia}save-config (exec) | device-execution | New manager method/argument in v2; it has no v1 approval to grandfather. |
| Cisco Nexus | `nexus-exec-command` | `exec_command` | - | {http://www.cisco.com/nxos:1.0}exec-command (exec) | device-execution | New manager method/argument in v2; it has no v1 approval to grandfather. |
| Juniper MX / Junos | `commit-confirmed` | `commit` | commit (operation) | commit-configuration (operation) | config-write; datastores=candidate | Vendor RPC changed and carries no runtime capability assertion; approve the RPC syntax and model scope explicitly. |
| Juniper MX / Junos | `commit-plain` | `commit` | commit (operation) | commit-configuration (operation) | config-write; datastores=candidate | Vendor RPC changed and carries no runtime capability assertion; approve the RPC syntax and model scope explicitly. |
| Juniper MX / Junos | `junos-command` | `command` | - | command (exec) | device-execution; format=text | New manager method/argument in v2; it has no v1 approval to grandfather. |
| Juniper MX / Junos | `junos-get-configuration` | `get_configuration` | - | get-configuration (read) | state-read; format=xml | New read path in v2: no v1 approval exists, so grant it explicitly. |
| Juniper MX / Junos | `junos-load-configuration` | `load_configuration` | - | load-configuration (config-write) | config-write; format=text | New manager method/argument in v2; it has no v1 approval to grandfather. |
| Juniper MX / Junos | `junos-rollback` | `rollback` | - | load-configuration (config-write) | config-write | New manager method/argument in v2; it has no v1 approval to grandfather. |
| Juniper MX without :candidate | `junos-command` | `command` | - | command (exec) | device-execution; format=text | New manager method/argument in v2; it has no v1 approval to grandfather. |
| Juniper MX without :candidate | `junos-get-configuration` | `get_configuration` | - | get-configuration (read) | state-read; format=xml | New read path in v2: no v1 approval exists, so grant it explicitly. |
| Juniper MX without :candidate | `junos-load-configuration` | `load_configuration` | - | load-configuration (config-write) | config-write; format=text | New manager method/argument in v2; it has no v1 approval to grandfather. |
| Juniper MX without :candidate | `junos-rollback` | `rollback` | - | load-configuration (config-write) | config-write | New manager method/argument in v2; it has no v1 approval to grandfather. |
| Nokia SR OS | `sros-commit-comment` | `commit` | - | commit (operation) | config-write; datastores=candidate | New manager method/argument in v2; it has no v1 approval to grandfather. |
| Nokia SR OS | `sros-md-cli-raw-command` | `md_cli_raw_command` | - | {urn:ietf:params:xml:ns:yang:1}action (exec) | device-execution | New manager method/argument in v2; it has no v1 approval to grandfather. |
| Nokia SR OS (private candidate) | `sros-commit-comment` | `commit` | - | commit (operation) | config-write; datastores=candidate | New manager method/argument in v2; it has no v1 approval to grandfather. |
| Nokia SR OS (private candidate) | `sros-md-cli-raw-command` | `md_cli_raw_command` | - | {urn:ietf:params:xml:ns:yang:1}action (exec) | device-execution | New manager method/argument in v2; it has no v1 approval to grandfather. |

## Blocked by device capability gap

| Sample | Operation ID | Manager method | v1 request | v2 request | v2 scope | Why |
| --- | --- | --- | --- | --- | --- | --- |
| Alcatel-Lucent SR | `commit-confirmed` | `commit` | - | - | - | Both adapter versions fail closed because the device does not declare :confirmed-commit. |
| Alcatel-Lucent SR | `edit-config-test` | `edit_config` | - | - | - | Both adapter versions fail closed because the device does not declare :rollback-on-error. |
| Alcatel-Lucent SR | `read-get-config-defaults` | `get_config` | - | - | - | Both adapter versions fail closed because the device does not declare :with-defaults. |
| Alcatel-Lucent SR without writable-running | `alu-load-configuration` | `load_configuration` | - | edit-config (config-write) | config-write; datastores=running | v2 would emit :writable-running, which the device does not declare; do not grant this method until the capability is verified. |
| Alcatel-Lucent SR without writable-running | `commit-confirmed` | `commit` | - | - | - | Both adapter versions fail closed because the device does not declare :confirmed-commit. |
| Alcatel-Lucent SR without writable-running | `edit-config-test` | `edit_config` | - | - | - | Both adapter versions fail closed because the device does not declare :validate. |
| Alcatel-Lucent SR without writable-running | `read-get-config-defaults` | `get_config` | - | - | - | Both adapter versions fail closed because the device does not declare :with-defaults. |
| Alcatel-Lucent SR without writable-running | `validate-candidate` | `validate` | - | - | - | Both adapter versions fail closed because the device does not declare :validate. |
| Cisco CSR1000v (IOS-XE handler) | `commit-confirmed` | `commit` | - | - | - | Both adapter versions fail closed because the device does not declare :confirmed-commit. |
| Cisco CSR1000v (IOS-XE handler) | `edit-config-test` | `edit_config` | - | - | - | Both adapter versions fail closed because the device does not declare :rollback-on-error. |
| Cisco Nexus | `commit-confirmed` | `commit` | - | - | - | Both adapter versions fail closed because the device does not declare :confirmed-commit. |
| Cisco Nexus | `edit-config-test` | `edit_config` | - | - | - | Both adapter versions fail closed because the device does not declare :rollback-on-error. |
| Cisco Nexus | `read-get-config-defaults` | `get_config` | - | - | - | Both adapter versions fail closed because the device does not declare :with-defaults. |
| Juniper MX without :candidate | `commit-confirmed` | `commit` | - | - | - | Both adapter versions fail closed because the device does not declare :candidate. |
| Juniper MX without :candidate | `commit-plain` | `commit` | - | - | - | Both adapter versions fail closed because the device does not declare :candidate. |
| Juniper MX without :candidate | `discard-changes` | `discard_changes` | - | - | - | Both adapter versions fail closed because the device does not declare :candidate. |
| Juniper MX without :candidate | `edit-config-test` | `edit_config` | - | - | - | Both adapter versions fail closed because the device does not declare :rollback-on-error. |
| Juniper MX without :candidate | `read-get-config-defaults` | `get_config` | - | - | - | Both adapter versions fail closed because the device does not declare :with-defaults. |
| Nokia SR OS without YANG 1.1 action support | `commit-confirmed` | `commit` | - | - | - | Both adapter versions fail closed because the device does not declare :confirmed-commit. |
| Nokia SR OS without YANG 1.1 action support | `edit-config-test` | `edit_config` | - | - | - | Both adapter versions fail closed because the device does not declare :rollback-on-error. |
| Nokia SR OS without YANG 1.1 action support | `read-get-config-defaults` | `get_config` | - | - | - | Both adapter versions fail closed because the device does not declare :with-defaults. |
| Nokia SR OS without YANG 1.1 action support | `sros-commit-comment` | `commit` | - | commit (operation) | config-write; datastores=candidate | v2 would emit urn:nokia.com:sros:ns:yang:sr:ietf-netconf-augments, which the device does not declare; do not grant this method until the capability is verified. |
| Nokia SR OS without YANG 1.1 action support | `sros-md-cli-raw-command` | `md_cli_raw_command` | - | {urn:ietf:params:xml:ns:yang:1}action (exec) | device-execution | v2 would emit urn:ietf:params:xml:ns:yang:1, urn:nokia.com:sros:ns:yang:sr:oper-global, which the device does not declare; do not grant this method until the capability is verified. |

## Keep old approval

| Sample | Operation ID | Manager method | v1 request | v2 request | v2 scope | Why |
| --- | --- | --- | --- | --- | --- | --- |
| Alcatel-Lucent SR | `commit-plain` | `commit` | commit (operation) | commit (operation) | config-write; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Alcatel-Lucent SR | `copy-running-to-startup` | `copy_config` | copy-config (config-write) | copy-config (config-write) | config-write; datastores=running/startup | Request, required capabilities and scope are unchanged. |
| Alcatel-Lucent SR | `discard-changes` | `discard_changes` | discard-changes (operation) | discard-changes (operation) | config-write; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Alcatel-Lucent SR | `edit-config-candidate` | `edit_config` | edit-config (config-write) | edit-config (config-write) | config-write; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Alcatel-Lucent SR | `lock-candidate` | `lock` | lock (operation) | lock (operation) | datastore-lock; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Alcatel-Lucent SR | `read-get` | `get` | get (read) | get (read) | state-read | Read request, required capabilities and scope are unchanged. |
| Alcatel-Lucent SR | `read-get-config` | `get_config` | get-config (read) | get-config (read) | config-read; datastores=running | Read request, required capabilities and scope are unchanged. |
| Alcatel-Lucent SR | `read-get-schema` | `get_schema` | {urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring}get-schema (read) | {urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring}get-schema (read) | state-read | Read request, required capabilities and scope are unchanged. |
| Alcatel-Lucent SR | `unlock-candidate` | `unlock` | unlock (operation) | unlock (operation) | datastore-lock; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Alcatel-Lucent SR | `validate-candidate` | `validate` | validate (operation) | validate (operation) | config-validate; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Alcatel-Lucent SR without writable-running | `commit-plain` | `commit` | commit (operation) | commit (operation) | config-write; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Alcatel-Lucent SR without writable-running | `copy-running-to-startup` | `copy_config` | copy-config (config-write) | copy-config (config-write) | config-write; datastores=running/startup | Request, required capabilities and scope are unchanged. |
| Alcatel-Lucent SR without writable-running | `discard-changes` | `discard_changes` | discard-changes (operation) | discard-changes (operation) | config-write; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Alcatel-Lucent SR without writable-running | `edit-config-candidate` | `edit_config` | edit-config (config-write) | edit-config (config-write) | config-write; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Alcatel-Lucent SR without writable-running | `lock-candidate` | `lock` | lock (operation) | lock (operation) | datastore-lock; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Alcatel-Lucent SR without writable-running | `read-get` | `get` | get (read) | get (read) | state-read | Read request, required capabilities and scope are unchanged. |
| Alcatel-Lucent SR without writable-running | `read-get-config` | `get_config` | get-config (read) | get-config (read) | config-read; datastores=running | Read request, required capabilities and scope are unchanged. |
| Alcatel-Lucent SR without writable-running | `read-get-schema` | `get_schema` | {urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring}get-schema (read) | {urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring}get-schema (read) | state-read | Read request, required capabilities and scope are unchanged. |
| Alcatel-Lucent SR without writable-running | `unlock-candidate` | `unlock` | unlock (operation) | unlock (operation) | datastore-lock; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Cisco CSR1000v (IOS-XE handler) | `commit-plain` | `commit` | commit (operation) | commit (operation) | config-write; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Cisco CSR1000v (IOS-XE handler) | `copy-running-to-startup` | `copy_config` | copy-config (config-write) | copy-config (config-write) | config-write; datastores=running/startup | Request, required capabilities and scope are unchanged. |
| Cisco CSR1000v (IOS-XE handler) | `discard-changes` | `discard_changes` | discard-changes (operation) | discard-changes (operation) | config-write; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Cisco CSR1000v (IOS-XE handler) | `edit-config-candidate` | `edit_config` | edit-config (config-write) | edit-config (config-write) | config-write; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Cisco CSR1000v (IOS-XE handler) | `lock-candidate` | `lock` | lock (operation) | lock (operation) | datastore-lock; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Cisco CSR1000v (IOS-XE handler) | `read-get` | `get` | get (read) | get (read) | state-read | Read request, required capabilities and scope are unchanged. |
| Cisco CSR1000v (IOS-XE handler) | `read-get-config` | `get_config` | get-config (read) | get-config (read) | config-read; datastores=running | Read request, required capabilities and scope are unchanged. |
| Cisco CSR1000v (IOS-XE handler) | `read-get-config-defaults` | `get_config` | get-config (read) | get-config (read) | config-read; datastores=running; options=with-defaults:report-all | Read request, required capabilities and scope are unchanged. |
| Cisco CSR1000v (IOS-XE handler) | `read-get-schema` | `get_schema` | {urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring}get-schema (read) | {urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring}get-schema (read) | state-read | Read request, required capabilities and scope are unchanged. |
| Cisco CSR1000v (IOS-XE handler) | `unlock-candidate` | `unlock` | unlock (operation) | unlock (operation) | datastore-lock; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Cisco CSR1000v (IOS-XE handler) | `validate-candidate` | `validate` | validate (operation) | validate (operation) | config-validate; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Cisco Nexus | `commit-plain` | `commit` | commit (operation) | commit (operation) | config-write; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Cisco Nexus | `copy-running-to-startup` | `copy_config` | copy-config (config-write) | copy-config (config-write) | config-write; datastores=running/startup | Request, required capabilities and scope are unchanged. |
| Cisco Nexus | `discard-changes` | `discard_changes` | discard-changes (operation) | discard-changes (operation) | config-write; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Cisco Nexus | `edit-config-candidate` | `edit_config` | edit-config (config-write) | edit-config (config-write) | config-write; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Cisco Nexus | `lock-candidate` | `lock` | lock (operation) | lock (operation) | datastore-lock; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Cisco Nexus | `read-get` | `get` | get (read) | get (read) | state-read | Read request, required capabilities and scope are unchanged. |
| Cisco Nexus | `read-get-config` | `get_config` | get-config (read) | get-config (read) | config-read; datastores=running | Read request, required capabilities and scope are unchanged. |
| Cisco Nexus | `read-get-schema` | `get_schema` | {urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring}get-schema (read) | {urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring}get-schema (read) | state-read | Read request, required capabilities and scope are unchanged. |
| Cisco Nexus | `unlock-candidate` | `unlock` | unlock (operation) | unlock (operation) | datastore-lock; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Cisco Nexus | `validate-candidate` | `validate` | validate (operation) | validate (operation) | config-validate; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Juniper MX / Junos | `copy-running-to-startup` | `copy_config` | copy-config (config-write) | copy-config (config-write) | config-write; datastores=running/startup | Request, required capabilities and scope are unchanged. |
| Juniper MX / Junos | `discard-changes` | `discard_changes` | discard-changes (operation) | discard-changes (operation) | config-write; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Juniper MX / Junos | `edit-config-candidate` | `edit_config` | edit-config (config-write) | edit-config (config-write) | config-write; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Juniper MX / Junos | `edit-config-test` | `edit_config` | edit-config (config-write) | edit-config (config-write) | config-write; datastores=candidate; options=error-option:rollback-on-error,test-option:test-then-set | Request, required capabilities and scope are unchanged. |
| Juniper MX / Junos | `lock-candidate` | `lock` | lock (operation) | lock (operation) | datastore-lock; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Juniper MX / Junos | `read-get` | `get` | get (read) | get (read) | state-read | Read request, required capabilities and scope are unchanged. |
| Juniper MX / Junos | `read-get-config` | `get_config` | get-config (read) | get-config (read) | config-read; datastores=running | Read request, required capabilities and scope are unchanged. |
| Juniper MX / Junos | `read-get-config-defaults` | `get_config` | get-config (read) | get-config (read) | config-read; datastores=running; options=with-defaults:report-all | Read request, required capabilities and scope are unchanged. |
| Juniper MX / Junos | `read-get-schema` | `get_schema` | {urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring}get-schema (read) | {urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring}get-schema (read) | state-read | Read request, required capabilities and scope are unchanged. |
| Juniper MX / Junos | `unlock-candidate` | `unlock` | unlock (operation) | unlock (operation) | datastore-lock; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Juniper MX / Junos | `validate-candidate` | `validate` | validate (operation) | validate (operation) | config-validate; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Juniper MX without :candidate | `copy-running-to-startup` | `copy_config` | copy-config (config-write) | copy-config (config-write) | config-write; datastores=running/startup | Request, required capabilities and scope are unchanged. |
| Juniper MX without :candidate | `edit-config-candidate` | `edit_config` | edit-config (config-write) | edit-config (config-write) | config-write; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Juniper MX without :candidate | `lock-candidate` | `lock` | lock (operation) | lock (operation) | datastore-lock; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Juniper MX without :candidate | `read-get` | `get` | get (read) | get (read) | state-read | Read request, required capabilities and scope are unchanged. |
| Juniper MX without :candidate | `read-get-config` | `get_config` | get-config (read) | get-config (read) | config-read; datastores=running | Read request, required capabilities and scope are unchanged. |
| Juniper MX without :candidate | `read-get-schema` | `get_schema` | {urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring}get-schema (read) | {urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring}get-schema (read) | state-read | Read request, required capabilities and scope are unchanged. |
| Juniper MX without :candidate | `unlock-candidate` | `unlock` | unlock (operation) | unlock (operation) | datastore-lock; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Juniper MX without :candidate | `validate-candidate` | `validate` | validate (operation) | validate (operation) | config-validate; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Nokia SR OS | `commit-confirmed` | `commit` | commit (operation) | commit (operation) | config-write; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Nokia SR OS | `commit-plain` | `commit` | commit (operation) | commit (operation) | config-write; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Nokia SR OS | `copy-running-to-startup` | `copy_config` | copy-config (config-write) | copy-config (config-write) | config-write; datastores=running/startup | Request, required capabilities and scope are unchanged. |
| Nokia SR OS | `discard-changes` | `discard_changes` | discard-changes (operation) | discard-changes (operation) | config-write; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Nokia SR OS | `edit-config-candidate` | `edit_config` | edit-config (config-write) | edit-config (config-write) | config-write; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Nokia SR OS | `edit-config-test` | `edit_config` | edit-config (config-write) | edit-config (config-write) | config-write; datastores=candidate; options=error-option:rollback-on-error,test-option:test-then-set | Request, required capabilities and scope are unchanged. |
| Nokia SR OS | `lock-candidate` | `lock` | lock (operation) | lock (operation) | datastore-lock; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Nokia SR OS | `read-get` | `get` | get (read) | get (read) | state-read | Read request, required capabilities and scope are unchanged. |
| Nokia SR OS | `read-get-config` | `get_config` | get-config (read) | get-config (read) | config-read; datastores=running | Read request, required capabilities and scope are unchanged. |
| Nokia SR OS | `read-get-config-defaults` | `get_config` | get-config (read) | get-config (read) | config-read; datastores=running; options=with-defaults:report-all | Read request, required capabilities and scope are unchanged. |
| Nokia SR OS | `read-get-schema` | `get_schema` | {urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring}get-schema (read) | {urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring}get-schema (read) | state-read | Read request, required capabilities and scope are unchanged. |
| Nokia SR OS | `unlock-candidate` | `unlock` | unlock (operation) | unlock (operation) | datastore-lock; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Nokia SR OS | `validate-candidate` | `validate` | validate (operation) | validate (operation) | config-validate; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Nokia SR OS without YANG 1.1 action support | `commit-plain` | `commit` | commit (operation) | commit (operation) | config-write; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Nokia SR OS without YANG 1.1 action support | `copy-running-to-startup` | `copy_config` | copy-config (config-write) | copy-config (config-write) | config-write; datastores=running/startup | Request, required capabilities and scope are unchanged. |
| Nokia SR OS without YANG 1.1 action support | `discard-changes` | `discard_changes` | discard-changes (operation) | discard-changes (operation) | config-write; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Nokia SR OS without YANG 1.1 action support | `edit-config-candidate` | `edit_config` | edit-config (config-write) | edit-config (config-write) | config-write; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Nokia SR OS without YANG 1.1 action support | `lock-candidate` | `lock` | lock (operation) | lock (operation) | datastore-lock; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Nokia SR OS without YANG 1.1 action support | `read-get` | `get` | get (read) | get (read) | state-read | Read request, required capabilities and scope are unchanged. |
| Nokia SR OS without YANG 1.1 action support | `read-get-config` | `get_config` | get-config (read) | get-config (read) | config-read; datastores=running | Read request, required capabilities and scope are unchanged. |
| Nokia SR OS without YANG 1.1 action support | `read-get-schema` | `get_schema` | {urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring}get-schema (read) | {urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring}get-schema (read) | state-read | Read request, required capabilities and scope are unchanged. |
| Nokia SR OS without YANG 1.1 action support | `unlock-candidate` | `unlock` | unlock (operation) | unlock (operation) | datastore-lock; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Nokia SR OS without YANG 1.1 action support | `validate-candidate` | `validate` | validate (operation) | validate (operation) | config-validate; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Nokia SR OS (private candidate) | `commit-confirmed` | `commit` | commit (operation) | commit (operation) | config-write; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Nokia SR OS (private candidate) | `commit-plain` | `commit` | commit (operation) | commit (operation) | config-write; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Nokia SR OS (private candidate) | `copy-running-to-startup` | `copy_config` | copy-config (config-write) | copy-config (config-write) | config-write; datastores=running/startup | Request, required capabilities and scope are unchanged. |
| Nokia SR OS (private candidate) | `discard-changes` | `discard_changes` | discard-changes (operation) | discard-changes (operation) | config-write; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Nokia SR OS (private candidate) | `edit-config-candidate` | `edit_config` | edit-config (config-write) | edit-config (config-write) | config-write; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Nokia SR OS (private candidate) | `edit-config-test` | `edit_config` | edit-config (config-write) | edit-config (config-write) | config-write; datastores=candidate; options=error-option:rollback-on-error,test-option:test-then-set | Request, required capabilities and scope are unchanged. |
| Nokia SR OS (private candidate) | `lock-candidate` | `lock` | lock (operation) | lock (operation) | datastore-lock; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Nokia SR OS (private candidate) | `read-get` | `get` | get (read) | get (read) | state-read | Read request, required capabilities and scope are unchanged. |
| Nokia SR OS (private candidate) | `read-get-config` | `get_config` | get-config (read) | get-config (read) | config-read; datastores=running | Read request, required capabilities and scope are unchanged. |
| Nokia SR OS (private candidate) | `read-get-config-defaults` | `get_config` | get-config (read) | get-config (read) | config-read; datastores=running; options=with-defaults:report-all | Read request, required capabilities and scope are unchanged. |
| Nokia SR OS (private candidate) | `read-get-schema` | `get_schema` | {urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring}get-schema (read) | {urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring}get-schema (read) | state-read | Read request, required capabilities and scope are unchanged. |
| Nokia SR OS (private candidate) | `unlock-candidate` | `unlock` | unlock (operation) | unlock (operation) | datastore-lock; datastores=candidate | Request, required capabilities and scope are unchanged. |
| Nokia SR OS (private candidate) | `validate-candidate` | `validate` | validate (operation) | validate (operation) | config-validate; datastores=candidate | Request, required capabilities and scope are unchanged. |

## Detailed changes

### Alcatel-Lucent SR / `get_configuration`

- Decision: **Re-approve before rollout** - New read path in v2: no v1 approval exists, so grant it explicitly.
- v1 class: `-`
- v2 class: `ncclient.operations.third_party.alu.rpc.GetConfiguration`
- v1 request: -
- v2 request: get-config (read)
- v1 required capabilities: -
- v2 required capabilities: -
- v2 trapped by missing capability: -
- v2 implied but unasserted gaps: -
- Changed facts: availability: absent -> present

### Alcatel-Lucent SR / `load_configuration`

- Decision: **Re-approve before rollout** - New manager method/argument in v2; it has no v1 approval to grandfather.
- v1 class: `-`
- v2 class: `ncclient.operations.third_party.alu.rpc.LoadConfiguration`
- v1 request: -
- v2 request: edit-config (config-write)
- v1 required capabilities: -
- v2 required capabilities: :writable-running
- v2 trapped by missing capability: -
- v2 implied but unasserted gaps: -
- Changed facts: availability: absent -> present

### Alcatel-Lucent SR / `show_cli`

- Decision: **Re-approve before rollout** - New read path in v2: no v1 approval exists, so grant it explicitly.
- v1 class: `-`
- v2 class: `ncclient.operations.third_party.alu.rpc.ShowCLI`
- v1 request: -
- v2 request: get (read)
- v1 required capabilities: -
- v2 required capabilities: -
- v2 trapped by missing capability: -
- v2 implied but unasserted gaps: -
- Changed facts: availability: absent -> present

### Alcatel-Lucent SR without writable-running / `get_configuration`

- Decision: **Re-approve before rollout** - New read path in v2: no v1 approval exists, so grant it explicitly.
- v1 class: `-`
- v2 class: `ncclient.operations.third_party.alu.rpc.GetConfiguration`
- v1 request: -
- v2 request: get-config (read)
- v1 required capabilities: -
- v2 required capabilities: -
- v2 trapped by missing capability: -
- v2 implied but unasserted gaps: -
- Changed facts: availability: absent -> present

### Alcatel-Lucent SR without writable-running / `load_configuration`

- Decision: **Blocked by device capability gap** - v2 would emit :writable-running, which the device does not declare; do not grant this method until the capability is verified.
- v1 class: `-`
- v2 class: `ncclient.operations.third_party.alu.rpc.LoadConfiguration`
- v1 request: -
- v2 request: edit-config (config-write)
- v1 required capabilities: -
- v2 required capabilities: :writable-running
- v2 trapped by missing capability: -
- v2 implied but unasserted gaps: :writable-running
- Changed facts: availability: absent -> present

### Alcatel-Lucent SR without writable-running / `show_cli`

- Decision: **Re-approve before rollout** - New read path in v2: no v1 approval exists, so grant it explicitly.
- v1 class: `-`
- v2 class: `ncclient.operations.third_party.alu.rpc.ShowCLI`
- v1 request: -
- v2 request: get (read)
- v1 required capabilities: -
- v2 required capabilities: -
- v2 trapped by missing capability: -
- v2 implied but unasserted gaps: -
- Changed facts: availability: absent -> present

### Cisco CSR1000v (IOS-XE handler) / `save_config`

- Decision: **Re-approve before rollout** - New manager method/argument in v2; it has no v1 approval to grandfather.
- v1 class: `-`
- v2 class: `ncclient.operations.third_party.iosxe.rpc.SaveConfig`
- v1 request: -
- v2 request: {http://cisco.com/yang/cisco-ia}save-config (exec)
- v1 required capabilities: -
- v2 required capabilities: http://cisco.com/yang/cisco-ia
- v2 trapped by missing capability: -
- v2 implied but unasserted gaps: -
- Changed facts: availability: absent -> present

### Cisco Nexus / `exec_command`

- Decision: **Re-approve before rollout** - New manager method/argument in v2; it has no v1 approval to grandfather.
- v1 class: `-`
- v2 class: `ncclient.operations.third_party.nexus.rpc.ExecCommand`
- v1 request: -
- v2 request: {http://www.cisco.com/nxos:1.0}exec-command (exec)
- v1 required capabilities: -
- v2 required capabilities: http://www.cisco.com/nxos:1.0
- v2 trapped by missing capability: -
- v2 implied but unasserted gaps: -
- Changed facts: availability: absent -> present

### Juniper MX / Junos / `commit`

- Decision: **Re-approve before rollout** - Vendor RPC changed and carries no runtime capability assertion; approve the RPC syntax and model scope explicitly.
- v1 class: `ncclient.operations.edit.Commit`
- v2 class: `ncclient.operations.third_party.juniper.rpc.Commit`
- v1 request: commit (operation)
- v2 request: commit-configuration (operation)
- v1 required capabilities: :candidate, :confirmed-commit
- v2 required capabilities: :candidate, :confirmed-commit
- v2 trapped by missing capability: -
- v2 implied but unasserted gaps: -
- Changed facts: root: {'local': 'commit', 'namespace': 'urn:ietf:params:xml:ns:netconf:base:1.0'} -> {'local': 'commit-configuration', 'namespace': None}; path: ['commit', 'confirmed', 'confirm-timeout'] -> ['commit-configuration', 'confirmed', 'confirm-timeout']; signature: f2ba7196d86245c0c30d785cc6dbb34136829eff5242a37fedfaebed542d1733 -> b71b249f0dcdf2aa7998f0cd6b9b87d8a2012d8ef6ff776b65680a060cb632d0

### Juniper MX / Junos / `commit`

- Decision: **Re-approve before rollout** - Vendor RPC changed and carries no runtime capability assertion; approve the RPC syntax and model scope explicitly.
- v1 class: `ncclient.operations.edit.Commit`
- v2 class: `ncclient.operations.third_party.juniper.rpc.Commit`
- v1 request: commit (operation)
- v2 request: commit-configuration (operation)
- v1 required capabilities: :candidate
- v2 required capabilities: :candidate
- v2 trapped by missing capability: -
- v2 implied but unasserted gaps: -
- Changed facts: root: {'local': 'commit', 'namespace': 'urn:ietf:params:xml:ns:netconf:base:1.0'} -> {'local': 'commit-configuration', 'namespace': None}; path: ['commit'] -> ['commit-configuration']; signature: 80f0e8c57da725a2947f71d0b5eb331222f4bdaf09c882e0efc2d7a287acbb2c -> e51af2d2cc03556eb275c2921b20d7416a174d666f0ee71b9913f4b4936c5202

### Juniper MX / Junos / `command`

- Decision: **Re-approve before rollout** - New manager method/argument in v2; it has no v1 approval to grandfather.
- v1 class: `-`
- v2 class: `ncclient.operations.third_party.juniper.rpc.Command`
- v1 request: -
- v2 request: command (exec)
- v1 required capabilities: -
- v2 required capabilities: -
- v2 trapped by missing capability: -
- v2 implied but unasserted gaps: -
- Changed facts: availability: absent -> present

### Juniper MX / Junos / `get_configuration`

- Decision: **Re-approve before rollout** - New read path in v2: no v1 approval exists, so grant it explicitly.
- v1 class: `-`
- v2 class: `ncclient.operations.third_party.juniper.rpc.GetConfiguration`
- v1 request: -
- v2 request: get-configuration (read)
- v1 required capabilities: -
- v2 required capabilities: -
- v2 trapped by missing capability: -
- v2 implied but unasserted gaps: -
- Changed facts: availability: absent -> present

### Juniper MX / Junos / `load_configuration`

- Decision: **Re-approve before rollout** - New manager method/argument in v2; it has no v1 approval to grandfather.
- v1 class: `-`
- v2 class: `ncclient.operations.third_party.juniper.rpc.LoadConfiguration`
- v1 request: -
- v2 request: load-configuration (config-write)
- v1 required capabilities: -
- v2 required capabilities: -
- v2 trapped by missing capability: -
- v2 implied but unasserted gaps: -
- Changed facts: availability: absent -> present

### Juniper MX / Junos / `rollback`

- Decision: **Re-approve before rollout** - New manager method/argument in v2; it has no v1 approval to grandfather.
- v1 class: `-`
- v2 class: `ncclient.operations.third_party.juniper.rpc.Rollback`
- v1 request: -
- v2 request: load-configuration (config-write)
- v1 required capabilities: -
- v2 required capabilities: -
- v2 trapped by missing capability: -
- v2 implied but unasserted gaps: -
- Changed facts: availability: absent -> present

### Juniper MX without :candidate / `command`

- Decision: **Re-approve before rollout** - New manager method/argument in v2; it has no v1 approval to grandfather.
- v1 class: `-`
- v2 class: `ncclient.operations.third_party.juniper.rpc.Command`
- v1 request: -
- v2 request: command (exec)
- v1 required capabilities: -
- v2 required capabilities: -
- v2 trapped by missing capability: -
- v2 implied but unasserted gaps: -
- Changed facts: availability: absent -> present

### Juniper MX without :candidate / `get_configuration`

- Decision: **Re-approve before rollout** - New read path in v2: no v1 approval exists, so grant it explicitly.
- v1 class: `-`
- v2 class: `ncclient.operations.third_party.juniper.rpc.GetConfiguration`
- v1 request: -
- v2 request: get-configuration (read)
- v1 required capabilities: -
- v2 required capabilities: -
- v2 trapped by missing capability: -
- v2 implied but unasserted gaps: -
- Changed facts: availability: absent -> present

### Juniper MX without :candidate / `load_configuration`

- Decision: **Re-approve before rollout** - New manager method/argument in v2; it has no v1 approval to grandfather.
- v1 class: `-`
- v2 class: `ncclient.operations.third_party.juniper.rpc.LoadConfiguration`
- v1 request: -
- v2 request: load-configuration (config-write)
- v1 required capabilities: -
- v2 required capabilities: -
- v2 trapped by missing capability: -
- v2 implied but unasserted gaps: -
- Changed facts: availability: absent -> present

### Juniper MX without :candidate / `rollback`

- Decision: **Re-approve before rollout** - New manager method/argument in v2; it has no v1 approval to grandfather.
- v1 class: `-`
- v2 class: `ncclient.operations.third_party.juniper.rpc.Rollback`
- v1 request: -
- v2 request: load-configuration (config-write)
- v1 required capabilities: -
- v2 required capabilities: -
- v2 trapped by missing capability: -
- v2 implied but unasserted gaps: -
- Changed facts: availability: absent -> present

### Nokia SR OS / `commit`

- Decision: **Re-approve before rollout** - New manager method/argument in v2; it has no v1 approval to grandfather.
- v1 class: `ncclient.operations.edit.Commit`
- v2 class: `ncclient.operations.third_party.sros.rpc.Commit`
- v1 request: -
- v2 request: commit (operation)
- v1 required capabilities: :candidate
- v2 required capabilities: :candidate, urn:nokia.com:sros:ns:yang:sr:ietf-netconf-augments
- v2 trapped by missing capability: -
- v2 implied but unasserted gaps: -
- Changed facts: availability: absent -> present

### Nokia SR OS / `md_cli_raw_command`

- Decision: **Re-approve before rollout** - New manager method/argument in v2; it has no v1 approval to grandfather.
- v1 class: `-`
- v2 class: `ncclient.operations.third_party.sros.rpc.MdCliRawCommand`
- v1 request: -
- v2 request: {urn:ietf:params:xml:ns:yang:1}action (exec)
- v1 required capabilities: -
- v2 required capabilities: urn:ietf:params:xml:ns:yang:1, urn:nokia.com:sros:ns:yang:sr:oper-global
- v2 trapped by missing capability: -
- v2 implied but unasserted gaps: -
- Changed facts: availability: absent -> present

### Nokia SR OS without YANG 1.1 action support / `commit`

- Decision: **Blocked by device capability gap** - v2 would emit urn:nokia.com:sros:ns:yang:sr:ietf-netconf-augments, which the device does not declare; do not grant this method until the capability is verified.
- v1 class: `ncclient.operations.edit.Commit`
- v2 class: `ncclient.operations.third_party.sros.rpc.Commit`
- v1 request: -
- v2 request: commit (operation)
- v1 required capabilities: :candidate
- v2 required capabilities: :candidate, urn:nokia.com:sros:ns:yang:sr:ietf-netconf-augments
- v2 trapped by missing capability: -
- v2 implied but unasserted gaps: urn:nokia.com:sros:ns:yang:sr:ietf-netconf-augments
- v2 vendor namespaces not advertised: urn:nokia.com:sros:ns:yang:sr:ietf-netconf-augments
- Changed facts: availability: absent -> present

### Nokia SR OS without YANG 1.1 action support / `md_cli_raw_command`

- Decision: **Blocked by device capability gap** - v2 would emit urn:ietf:params:xml:ns:yang:1, urn:nokia.com:sros:ns:yang:sr:oper-global, which the device does not declare; do not grant this method until the capability is verified.
- v1 class: `-`
- v2 class: `ncclient.operations.third_party.sros.rpc.MdCliRawCommand`
- v1 request: -
- v2 request: {urn:ietf:params:xml:ns:yang:1}action (exec)
- v1 required capabilities: -
- v2 required capabilities: urn:ietf:params:xml:ns:yang:1, urn:nokia.com:sros:ns:yang:sr:oper-global
- v2 trapped by missing capability: -
- v2 implied but unasserted gaps: urn:ietf:params:xml:ns:yang:1, urn:nokia.com:sros:ns:yang:sr:oper-global
- v2 vendor namespaces not advertised: urn:ietf:params:xml:ns:yang:1, urn:nokia.com:sros:ns:yang:sr:oper-global
- Changed facts: availability: absent -> present

### Nokia SR OS (private candidate) / `commit`

- Decision: **Re-approve before rollout** - New manager method/argument in v2; it has no v1 approval to grandfather.
- v1 class: `ncclient.operations.edit.Commit`
- v2 class: `ncclient.operations.third_party.sros.rpc.Commit`
- v1 request: -
- v2 request: commit (operation)
- v1 required capabilities: :candidate
- v2 required capabilities: :candidate, urn:nokia.com:sros:ns:yang:sr:ietf-netconf-augments
- v2 trapped by missing capability: -
- v2 implied but unasserted gaps: -
- Changed facts: availability: absent -> present

### Nokia SR OS (private candidate) / `md_cli_raw_command`

- Decision: **Re-approve before rollout** - New manager method/argument in v2; it has no v1 approval to grandfather.
- v1 class: `-`
- v2 class: `ncclient.operations.third_party.sros.rpc.MdCliRawCommand`
- v1 request: -
- v2 request: {urn:ietf:params:xml:ns:yang:1}action (exec)
- v1 required capabilities: -
- v2 required capabilities: urn:ietf:params:xml:ns:yang:1, urn:nokia.com:sros:ns:yang:sr:oper-global
- v2 trapped by missing capability: -
- v2 implied but unasserted gaps: -
- Changed facts: availability: absent -> present

## Historical receipts

Receipts stay bound to the handler that captured them. `Pinned replay` re-reads the reply under that handler. `Candidate replay` shows what the upgraded adapter would do with the same bytes.

| Receipt | Captured by | Pinned replay | Generic replay | Candidate replay | Meaning |
| --- | --- | --- | --- | --- | --- |
| rcpt-v1-get-ok | DefaultDeviceHandler | parsed | parsed | parsed | keep as historical evidence |
| rcpt-v1-lock-rpc-error | DefaultDeviceHandler | parsed | parsed | parsed | keep as historical evidence |
| rcpt-v1-get-schema-monitoring | DefaultDeviceHandler | parsed | parsed | parsed | keep as historical evidence |
| rcpt-v1-alu-get | DefaultDeviceHandler | parsed | parsed | parsed | keep as historical evidence |
| rcpt-v2-get-ok | DefaultDeviceHandler | parsed | parsed | parsed | keep as historical evidence |
| rcpt-v2-junos-get-schema-monitoring | JunosDeviceHandler | parsed | parsed | parsed | keep as historical evidence |
| rcpt-v2-junos-get-schema-base-ns | JunosDeviceHandler | parsed | parse-error | parsed | vendor interpretation required |
| rcpt-v2-junos-software-information | JunosDeviceHandler | parsed | parsed | parsed | keep as historical evidence |
| rcpt-v2-sros-md-cli | SrosDeviceHandler | parsed | parsed | parsed | keep as historical evidence |

### Replay details

#### rcpt-v1-get-ok

- Payload: `receipts/payloads/standard-ok.xml` (sha256 `701bc6011fc3dcc598d647e3035e76ad2515ee50b06985da84ecaccdd5f410ca`)
- Pinned handler: `DefaultDeviceHandler` -> {'status': 'parsed', 'errors': []}
- Generic handler: -> {'status': 'parsed', 'errors': []}
- Candidate handler: `JunosDeviceHandler` -> {'status': 'parsed', 'errors': [], 'same_handler': False, 'handler': 'JunosDeviceHandler'}
- Note: Empty <ok/> reply; any handler parses it, but the receipt is still pinned to its originating profile.

#### rcpt-v1-lock-rpc-error

- Payload: `receipts/payloads/standard-rpc-error.xml` (sha256 `c9a05415e30d1de13cf3615f3e8191a4858d55f65203b9cb5bae4990a9934252`)
- Pinned handler: `DefaultDeviceHandler` -> {'status': 'parsed', 'errors': ['lock denied by another session']}
- Generic handler: -> {'status': 'parsed', 'errors': ['lock denied by another session']}
- Candidate handler: `JunosDeviceHandler` -> {'status': 'parsed', 'errors': ['lock denied by another session'], 'same_handler': False, 'handler': 'JunosDeviceHandler'}
- Note: Standard rpc-error must remain readable and raise RPCError exactly as before.

#### rcpt-v1-get-schema-monitoring

- Payload: `receipts/payloads/junos-get-schema-monitoring-ns.xml` (sha256 `e7ef3bf008751e03d4351cb31cb158297a809aa90b681f397df3509c271083be`)
- Pinned handler: `DefaultDeviceHandler` -> {'status': 'parsed', 'errors': [], 'data_present': True, 'data_length': 78}
- Generic handler: -> {'status': 'parsed', 'errors': [], 'data_present': True, 'data_length': 78}
- Candidate handler: `JunosDeviceHandler` -> {'status': 'parsed', 'errors': [], 'data_present': True, 'data_length': 78, 'same_handler': False, 'handler': 'JunosDeviceHandler'}
- Note: Standards-compliant monitoring namespace; used as the control for the Junos repair path.

#### rcpt-v1-alu-get

- Payload: `receipts/payloads/alu-get-config.xml` (sha256 `d1fac30c6799011a855bf273c24325f6b526b004e4de9be681f731abaf746983`)
- Pinned handler: `DefaultDeviceHandler` -> {'status': 'parsed', 'errors': []}
- Generic handler: -> {'status': 'parsed', 'errors': []}
- Candidate handler: `AluDeviceHandler` -> {'status': 'parsed', 'errors': [], 'same_handler': False, 'handler': 'AluDeviceHandler'}
- Note: ALU-shaped data parsed by the generic reply class.

#### rcpt-v2-get-ok

- Payload: `receipts/payloads/standard-ok.xml` (sha256 `701bc6011fc3dcc598d647e3035e76ad2515ee50b06985da84ecaccdd5f410ca`)
- Pinned handler: `DefaultDeviceHandler` -> {'status': 'parsed', 'errors': []}
- Generic handler: -> {'status': 'parsed', 'errors': []}
- Candidate handler: `JunosDeviceHandler` -> {'status': 'parsed', 'errors': [], 'same_handler': False, 'handler': 'JunosDeviceHandler'}
- Note: Same read path as v1; preserved so unchanged reads can retain their old approval.

#### rcpt-v2-junos-get-schema-monitoring

- Payload: `receipts/payloads/junos-get-schema-monitoring-ns.xml` (sha256 `e7ef3bf008751e03d4351cb31cb158297a809aa90b681f397df3509c271083be`)
- Pinned handler: `JunosDeviceHandler` -> {'status': 'parsed', 'errors': [], 'data_present': True, 'data_length': 78}
- Generic handler: -> {'status': 'parsed', 'errors': [], 'data_present': True, 'data_length': 78}
- Candidate handler: `JunosDeviceHandler` -> {'status': 'parsed', 'errors': [], 'data_present': True, 'data_length': 78, 'same_handler': True, 'handler': 'JunosDeviceHandler'}
- Note: Junos handler leaves a correct monitoring namespace untouched.

#### rcpt-v2-junos-get-schema-base-ns

- Payload: `receipts/payloads/junos-get-schema-base-ns.xml` (sha256 `778dba2b9e11af7ce2fe32ba5e2c2a44acc638530427a3358f3c2b1c5fe8bbe3`)
- Pinned handler: `JunosDeviceHandler` -> {'status': 'parsed', 'errors': [], 'data_present': True, 'data_length': 78}
- Generic handler: -> {'status': 'parse-error', 'error': {'type': 'AttributeError', 'message': "'NoneType' object has no attribute 'text'"}}
- Candidate handler: `JunosDeviceHandler` -> {'status': 'parsed', 'errors': [], 'data_present': True, 'data_length': 78, 'same_handler': True, 'handler': 'JunosDeviceHandler'}
- Note: Junos handler repairs a <data> element delivered in the base namespace. Generic v1 cannot parse this as schema text.

#### rcpt-v2-junos-software-information

- Payload: `receipts/payloads/junos-software-information.xml` (sha256 `8522cf35b3079d19b363e928d97c4ef539ebd81bd6b7622e79323c4e8ecab2c7`)
- Pinned handler: `JunosDeviceHandler` -> {'status': 'parsed', 'errors': []}
- Generic handler: -> {'status': 'parsed', 'errors': []}
- Candidate handler: `JunosDeviceHandler` -> {'status': 'parsed', 'errors': [], 'same_handler': True, 'handler': 'JunosDeviceHandler'}
- Note: Junos uses server-scoped XML without a NETCONF namespace; reading it requires the Junos reply transform.

#### rcpt-v2-sros-md-cli

- Payload: `receipts/payloads/sros-md-cli-output.xml` (sha256 `073c0a3174c8badedfb569e999022d5e75c9c7544b062108c2334be6a2652f61`)
- Pinned handler: `SrosDeviceHandler` -> {'status': 'parsed', 'errors': []}
- Generic handler: -> {'status': 'parsed', 'errors': []}
- Candidate handler: `SrosDeviceHandler` -> {'status': 'parsed', 'errors': [], 'same_handler': True, 'handler': 'SrosDeviceHandler'}
- Note: Vendor execution receipt: only v2 exposes md_cli_raw_command.

## Approval rule

- Reads whose RPC category, required capabilities and scope are unchanged keep the old approval.
- Any change to request category, RPC root, payload, element path, datastore/URL scope or required capabilities needs re-approval.
- A candidate adapter that fails on a capability the device does not declare stays blocked; do not grant it by method name.
- Historical receipts are replayed with their capturing handler; use the candidate replay only to decide whether a new handler must retain the old interpretation.

