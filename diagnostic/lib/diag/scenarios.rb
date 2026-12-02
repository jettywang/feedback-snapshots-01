# frozen_string_literal: true

module Diag
  # The three rerunnable startup schemes required by the deployment diagnosis.
  #
  # Each scheme boots a real Rails 8.1 application with the real RequestStore
  # Railtie present (the gem is loaded from the repository checkout), and each
  # scheme serves exactly two requests: one normal request and one failure
  # handled by the host error page.
  SCENARIOS = {
    "auto" => {
      id: "auto",
      title: "方案一 · 默认自动登记（Railtie 唯一登记）",
      startup: "宿主不登记 RequestStore；RequestStore::Railtie 的 " \
               "initializer `request_store.insert_middleware` 按插入条件自动插入。",
      host_request_store_registrations: 0,
      reload_cycle: false,
      reloading_enabled: false,
      expected_rs_entries: 1,
      expected_error_page_marker: "failure",
      expected_error_page_active: true,
      switching_basis: "栈中只有 Railtie 在 ActionDispatch::RequestId 之后插入的一条 " \
                       "RequestStore::Middleware，且它位于 ActionDispatch::ShowExceptions 外侧；" \
                       "失败时 ShowExceptions 调用宿主错误页仍处于该 RS 帧内，控制器写入的标记可读。"
    },
    "host_adjust" => {
      id: "host_adjust",
      title: "方案二 · 宿主显式调整（宿主 tail 登记 + Railtie 自动登记共存）",
      startup: "宿主按 README 的手动方式 `config.middleware.use RequestStore::Middleware` " \
               "把自己的登记放在栈尾（紧贴 Routes 端点）；Railtie 仍在 RequestId 之后自动插入一条。" \
               "同类名两条、来源不同、位置不同。",
      host_request_store_registrations: 1,
      reload_cycle: false,
      reloading_enabled: false,
      expected_rs_entries: 2,
      expected_error_page_marker: nil,
      expected_error_page_active: false,
      switching_basis: "运行时先进入 Railtie 那条（RequestId 后、ShowExceptions 前），" \
                       "最后进入宿主 tail 那条（ShowExceptions 内侧、紧贴端点）。失败展开时，" \
                       "最内层宿主 RS 的 ensure 先执行 end!/clear!，把当前线程 store 换成空哈希；" \
                       "随后 ShowExceptions 才调用宿主错误页，因此错误页读到 marker=nil、active=false。" \
                       "决定失败请求状态可读性的是宿主这条最内层登记的位置，而不是 Railtie 的外层登记。"
    },
    "reload_duplicate" => {
      id: "reload_duplicate",
      title: "方案三 · 应用重载后重复登记（重载阶段重放宿主登记）",
      startup: "复现“应用重载后宿主登记阶段被再次执行”的部署状态：栈计划中同时保留 boot 阶段的宿主 " \
               "`config.middleware.use RequestStore::Middleware`（generation=1）与 reload 阶段重放的同名登记 " \
               "（generation=2，回溯点同为宿主登记 helper 但阶段标签为 host_reload），Railtie 的自动插入照常发生；" \
               "Rails 仍通过自己的 initialize!/Finisher 栈构造路径生成最终栈。启动后额外执行一次真实 " \
               "`app.reloader.reload!` 周期以核对重载回调（含 RequestStore Railtie 注册的 to_complete 清理）。",
      host_request_store_registrations: 2,
      reload_cycle: true,
      reloading_enabled: true,
      expected_rs_entries: 3,
      expected_error_page_marker: nil,
      expected_error_page_active: false,
      switching_basis: "最终三条同名 RS：railtie@boot（RequestId 后）、host@boot（tail）、" \
                       "host@reload（tail 最末、最贴近端点）。每次请求三条都进入，来源可由 " \
                       "instance→entry→registration 台账逐一对应；失败时最内层 reload 登记最先 " \
                       "cleanup，错误页同样读到空状态。重载重放登记使同一类名在一份栈里出现多次，" \
                       "诊断按登记阶段与调用实例区分每次调用的来源。"
    }
  }.freeze
end
