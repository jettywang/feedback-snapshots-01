#!/usr/bin/env ruby
# frozen_string_literal: true

# 可复跑的 RequestStore nil 取值诊断。
#
# 只通过 RequestStore 的公开入口（store / store= / fetch / write / delete）
# 操作两份记录型 Hash；记录型 Hash 仅用于留下“哪份 store 在何时被
# 读取、判断存在性或写入”的证据，不改变 RequestStore 的实现。
#
# 运行：
#   .feedback/bundle-env exec ruby -Ilib diagnostics/nil_fetch_diagnostic.rb
#
# 一旦任一预期不成立，脚本以非零码退出。

lib = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(lib) unless $LOAD_PATH.include?(lib)
require "request_store"

KEY = :reconcile
TRACE = []

class RecordingStore < Hash
  attr_reader :label

  def initialize(label)
    super()
    @label = label
  end

  def [](key)
    value = super
    log(:read, key, value)
    value
  end

  def []=(key, value)
    log(:write, key, value)
    super
  end

  def key?(key)
    present = super
    log(:key?, key, present)
    present
  end

  def delete(key, &block)
    existed = raw_key?(key)
    value = existed ? raw_read(key) : :__absent__
    result = super(key, &block)
    log(:delete, key, value, existed: existed)
    result
  end

  # 快照方法刻意绕过上面的观察方法，避免“看状态”本身污染操作轨迹。
  def raw_key?(key)
    Hash.instance_method(:key?).bind(self).call(key)
  end

  def raw_read(key)
    Hash.instance_method(:[]).bind(self).call(key)
  end

  private

  def log(op, key, value, existed: nil)
    event = {
      store: @label,
      op: op,
      key: key,
      value: value,
      value_class: value.class,
      value_oid: value.object_id
    }
    event[:existed] = existed unless existed.nil?
    TRACE << event
  end
end

class Diagnostic
  def initialize
    @outer = RecordingStore.new(:outer)
    @inner = RecordingStore.new(:inner)
    @checks = []
    RequestStore.clear!
    RequestStore.store = @outer
    seed_inner_nil
  end

  def run
    banner
    puts "初始状态："
    puts "  外层键存在? #{fmt(@outer.raw_key?(KEY))}；内层键存在? #{fmt(@inner.raw_key?(KEY))}"
    puts "  外层键值=#{@outer.raw_read(KEY).inspect}；内层键值=#{@inner.raw_read(KEY).inspect}"
    puts "  nil 是解释器单例，nil.object_id=#{nil.object_id}；后文所有 nil 的 oid 都相同。"

    phase1
    phase2
    phase3
    phase4
    phase5
    summary
    @checks.all? ? 0 : 1
  end

  private

  def seed_inner_nil
    switch_to(@inner) { RequestStore.write(KEY, nil) }
  end

  def switch_to(store)
    saved = RequestStore.store
    RequestStore.store = store
    yield
  ensure
    RequestStore.store = saved
  end

  def current_store
    store = RequestStore.store
    return :outer if store.equal?(@outer)
    return :inner if store.equal?(@inner)

    :other
  end

  def state(store)
    present = store.raw_key?(KEY)
    {
      present: present,
      value: present ? store.raw_read(KEY) : :__absent__,
      value_class: present ? store.raw_read(KEY).class : :__absent__,
      value_oid: present ? store.raw_read(KEY).object_id : :__absent__
    }
  end

  def fmt(present)
    present ? "true" : "false"
  end

  def show_state(label, store)
    s = state(store)
    if s[:present]
      puts "- #{label}: 键存在? true；值=#{s[:value].inspect}；class=#{s[:value_class]}；oid=#{s[:value_oid]}"
    else
      puts "- #{label}: 键存在? false（无键）"
    end
    s
  end

  def events_since(mark)
    TRACE[mark..] || []
  end

  def show_events(events)
    if events.empty?
      puts "- 本阶段操作轨迹：无"
      return
    end

    puts "- 本阶段操作轨迹（按调用顺序）："
    events.each_with_index do |event, index|
      extra = event.key?(:existed) ? "；删除前存在? #{event[:existed]}" : ""
      puts format("  %2d. [%s] %-6s %s => %s；class=%s；oid=%s%s",
                  index + 1, event[:store], event[:op], event[:key].inspect,
                  event[:value].inspect, event[:value_class], event[:value_oid], extra)
    end
  end

  def write_targets(events)
    counts = { outer: 0, inner: 0 }
    events.each { |event| counts[event[:store]] += 1 if event[:op] == :write }
    "outer=#{counts[:outer]}，inner=#{counts[:inner]}"
  end

  # 支持台只用公开入口能看到什么。放在原始状态与轨迹之后调用，
  # 因此这些观察不会混入本阶段的操作证据。
  def public_view(label, store)
    switch_to(store) do
      exists = RequestStore.exist?(KEY)
      value = RequestStore.read(KEY)
      puts "- 公开入口复核（#{label}）：exist?=#{exists}；read=#{value.inspect}；oid=#{value.object_id}"
    end
  end

  def expect(label, actual, expected)
    ok = actual == expected
    @checks << [label, ok, actual, expected]
    prefix = ok ? "PASS" : "FAIL"
    puts "  [#{prefix}] #{label}：实际=#{actual.inspect}；预期=#{expected.inspect}"
    ok
  end

  def banner
    puts "RequestStore nil 取值诊断（key=#{KEY.inspect}）"
    puts "ruby=#{RUBY_VERSION}；request_store=#{RequestStore::VERSION}"
    puts "只使用 RequestStore 的公开入口；两份 store 都是记录型 Hash。"
    puts
  end

  def phase(number, title)
    @phase_outer_calls = 0
    @phase_inner_calls = 0
    puts
    puts "=" * 72
    puts "阶段 #{number}：#{title}"
    puts "=" * 72
  end

  def phase1
    phase(1, "内层已有 nil：应命中，不得进入内层生成器")
    show_state("调用前的外层", @outer)
    show_state("调用前的内层", @inner)
    mark = TRACE.length

    result = RequestStore.fetch(KEY) do
      @phase_outer_calls += 1
      switch_to(@inner) do
        RequestStore.fetch(KEY) do
          @phase_inner_calls += 1
          raise "阶段 1 内层生成器不应被调用"
        end
      end
    end

    events = events_since(mark)
    puts "- 实际生成器调用：outer=#{@phase_outer_calls}，inner=#{@phase_inner_calls}"
    show_events(events)
    show_state("调用后的外层", @outer)
    show_state("调用后的内层", @inner)
    puts "- 返回对象：#{result.inspect}；class=#{result.class}；oid=#{result.object_id}"
    puts "- 本阶段写入：#{write_targets(events)}"
    puts "- 异常后当前 store：#{current_store}"
    puts "- 判断：内层键在调用前已存在且值为 nil，内层生成器调用数为 0，说明进行了内层命中；外层本身无键，外层生成器被调用一次，生成的 nil 写回了外层。"
    public_view("外层", @outer)
    public_view("内层", @inner)

    expect("阶段 1 外层生成器调用次数", @phase_outer_calls, 1)
    expect("阶段 1 内层生成器调用次数", @phase_inner_calls, 0)
    expect("阶段 1 外层写入次数", write_targets(events), "outer=1，inner=0")
    expect("阶段 1 调用后外层键存在", @outer.raw_key?(KEY), true)
    expect("阶段 1 调用后内层键存在", @inner.raw_key?(KEY), true)
    expect("阶段 1 调用后当前 store", current_store, :outer)
  end

  def phase2
    phase(2, "删除内层 nil 后：内层应进入生成器重新计算并写回")
    puts "- 准备：通过公开入口同时删除外层与内层同名键，使外层生成路径能够进入内层。"
    RequestStore.delete(KEY)
    switch_to(@inner) { RequestStore.delete(KEY) }
    show_state("调用前的外层", @outer)
    show_state("调用前的内层", @inner)
    mark = TRACE.length

    result = RequestStore.fetch(KEY) do
      @phase_outer_calls += 1
      switch_to(@inner) do
        RequestStore.fetch(KEY) do
          @phase_inner_calls += 1
          nil
        end
      end
    end

    events = events_since(mark)
    puts "- 实际生成器调用：outer=#{@phase_outer_calls}，inner=#{@phase_inner_calls}"
    show_events(events)
    show_state("调用后的外层", @outer)
    show_state("调用后的内层", @inner)
    puts "- 返回对象：#{result.inspect}；class=#{result.class}；oid=#{result.object_id}"
    puts "- 本阶段写入：#{write_targets(events)}"
    puts "- 异常后当前 store：#{current_store}"
    puts "- 判断：内层键已删除，内层 fetch 先判断键不存在，再真实调用内层生成器一次；生成器算出的 nil 由内层 fetch 写回内层，外层 fetch 同时把它写回外层。写入事件而不是显示值，证明两条路径都发生了保存。"
    public_view("外层", @outer)
    public_view("内层", @inner)

    expect("阶段 2 外层生成器调用次数", @phase_outer_calls, 1)
    expect("阶段 2 内层生成器调用次数", @phase_inner_calls, 1)
    expect("阶段 2 两份 store 写入次数", write_targets(events), "outer=1，inner=1")
    expect("阶段 2 调用后外层键存在", @outer.raw_key?(KEY), true)
    expect("阶段 2 调用后内层键存在", @inner.raw_key?(KEY), true)
    expect("阶段 2 调用后当前 store", current_store, :outer)
  end

  def phase3
    phase(3, "内层生成器正常抛错：处理后当前 store 应已恢复，且两份 store 都不得写入")
    puts "- 准备：再次删除两份 store 的同名键，明确构造“内层第二次生成”且外层尚无键的场景。"
    RequestStore.delete(KEY)
    switch_to(@inner) { RequestStore.delete(KEY) }
    show_state("调用前的外层", @outer)
    show_state("调用前的内层", @inner)
    mark = TRACE.length
    error = nil

    begin
      RequestStore.fetch(KEY) do
        @phase_outer_calls += 1
        switch_to(@inner) do
          RequestStore.fetch(KEY) do
            @phase_inner_calls += 1
            raise RuntimeError, "内层生成失败（正常抛错）"
          end
        end
      end
    rescue RuntimeError => caught
      error = caught
    end

    events = events_since(mark)
    puts "- 实际生成器调用：outer=#{@phase_outer_calls}，inner=#{@phase_inner_calls}"
    show_events(events)
    puts "- 捕获异常：#{error.class}：#{error.message}"
    show_state("异常后的外层", @outer)
    show_state("异常后的内层", @inner)
    puts "- 本阶段写入：#{write_targets(events)}"
    puts "- 异常后当前 store：#{current_store}（外层对象 equal? #{RequestStore.store.equal?(@outer)}）"
    puts "- 判断：内层生成器真实进入后抛出 RuntimeError；内层 fetch 在写回前退出，外层 fetch 也在第一次写回前退出。事件轨迹没有任何 write，键存在性均为 false，说明报错这一路根本没有写回。ensure 已把当前 store 恢复为外层。"
    public_view("外层", @outer)
    public_view("内层", @inner)

    expect("阶段 3 外层生成器调用次数", @phase_outer_calls, 1)
    expect("阶段 3 内层生成器调用次数", @phase_inner_calls, 1)
    expect("阶段 3 捕获异常类", error&.class, RuntimeError)
    expect("阶段 3 本阶段写入", write_targets(events), "outer=0，inner=0")
    expect("阶段 3 异常后外层键存在", @outer.raw_key?(KEY), false)
    expect("阶段 3 异常后内层键存在", @inner.raw_key?(KEY), false)
    expect("阶段 3 异常后当前 store", current_store, :outer)
  end

  def phase4
    phase(4, "异常处理后从外层再取一次：外层应真正进入生成并成功写回")
    show_state("重取前的外层", @outer)
    show_state("重取前的内层", @inner)
    mark = TRACE.length

    result = RequestStore.fetch(KEY) do
      @phase_outer_calls += 1
      switch_to(@inner) do
        RequestStore.fetch(KEY) do
          @phase_inner_calls += 1
          nil
        end
      end
    end

    events = events_since(mark)
    puts "- 实际生成器调用：outer=#{@phase_outer_calls}，inner=#{@phase_inner_calls}"
    show_events(events)
    show_state("重取后的外层", @outer)
    show_state("重取后的内层", @inner)
    puts "- 返回对象：#{result.inspect}；class=#{result.class}；oid=#{result.object_id}"
    puts "- 本阶段写入：#{write_targets(events)}"
    puts "- 异常后当前 store：#{current_store}"
    puts "- 判断：阶段 3 结束时外层无键，所以这次是真实的外层 MISS；外层生成器再次被调用，内层也重新计算，两个 nil 分别写入各自 store。与阶段 3 对比，成功路径有 write、失败路径没有 write。"
    public_view("外层", @outer)
    public_view("内层", @inner)

    expect("阶段 4 外层生成器调用次数", @phase_outer_calls, 1)
    expect("阶段 4 内层生成器调用次数", @phase_inner_calls, 1)
    expect("阶段 4 本阶段写入", write_targets(events), "outer=1，inner=1")
    expect("阶段 4 重取后外层键存在", @outer.raw_key?(KEY), true)
    expect("阶段 4 重取后内层键存在", @inner.raw_key?(KEY), true)
    expect("阶段 4 重取后当前 store", current_store, :outer)
  end

  def phase5
    phase(5, "对照：外层尚无键时成功生成，写回对象应等于实际生成对象")
    RequestStore.delete(KEY)
    show_state("调用前的外层", @outer)
    show_state("调用前的内层", @inner)
    generated = Object.new
    mark = TRACE.length

    result = RequestStore.fetch(KEY) do
      @phase_outer_calls += 1
      generated
    end

    events = events_since(mark)
    stored = @outer.raw_read(KEY)
    puts "- 实际生成器调用：outer=#{@phase_outer_calls}，inner=#{@phase_inner_calls}"
    show_events(events)
    show_state("调用后的外层", @outer)
    show_state("调用后的内层", @inner)
    puts "- 生成器对象：#{generated.inspect}；oid=#{generated.object_id}"
    puts "- 返回对象：#{result.inspect}；oid=#{result.object_id}"
    puts "- 外层实际保存对象：#{stored.inspect}；oid=#{stored.object_id}"
    puts "- 本阶段写入：#{write_targets(events)}"
    puts "- 异常后当前 store：#{current_store}"
    puts "- 判断：外层键在调用前不存在，生成器真实执行一次并返回一个唯一对象；写回事件中的对象 oid 与返回对象、外层实际保存对象一致，证明“算出后保存”。本阶段未切到内层，内层保持原样（其 nil 仍在）。"
    public_view("外层", @outer)
    public_view("内层", @inner)

    expect("阶段 5 外层生成器调用次数", @phase_outer_calls, 1)
    expect("阶段 5 内层生成器调用次数", @phase_inner_calls, 0)
    expect("阶段 5 本阶段写入", write_targets(events), "outer=1，inner=0")
    expect("阶段 5 返回对象与生成对象同一", result.equal?(generated), true)
    expect("阶段 5 外层保存对象与生成对象同一", stored.equal?(generated), true)
    expect("阶段 5 外层键存在", @outer.raw_key?(KEY), true)
    expect("阶段 5 调用后当前 store", current_store, :outer)
  end

  def summary
    puts
    puts "=" * 72
    puts "判定汇总"
    puts "=" * 72
    failed = @checks.reject { |_, ok, _, _| ok }
    if failed.empty?
      puts "- 全部 #{@checks.length} 项断言通过。"
    else
      puts "- #{failed.length}/#{@checks.length} 项断言失败："
      failed.each { |label, _, actual, expected| puts "  - #{label}：实际=#{actual.inspect}；预期=#{expected.inspect}" }
    end
    puts
    puts "证据矩阵（值同为 nil 时，靠生成器调用、key? 与 write 事件区分）："
    puts "  阶段 1：outer 生成器=1，inner 生成器=0；调用前 outer 无键 / inner 有 nil；写 outer=1, inner=0；结果内层 HIT，外层 MISS→保存。"
    puts "  阶段 2：outer 生成器=1，inner 生成器=1；调用前两份均无键；写 outer=1, inner=1；结果两边均 MISS→各自保存。"
    puts "  阶段 3：outer 生成器=1，inner 生成器=1（抛错）；调用前两份均无键；写 outer=0, inner=0；结果异常退出，未写回，当前 store 已恢复为 outer。"
    puts "  阶段 4：outer 生成器=1，inner 生成器=1；重取前两份均无键；写 outer=1, inner=1；结果外层真实 MISS→成功保存。"
    puts "  阶段 5：outer 生成器=1，inner 生成器=0；外层无键；写 outer=1, inner=0；结果唯一对象被原样保存。"
    puts
    puts "注意：nil 是单例（本运行 oid=#{nil.object_id}），阶段 1–4 的返回值显示值完全相同，"
    puts "单看“结果都是 nil”无法证明命中、生成或写回；上述 key? 事件、生成器调用次数与 write 目标才是归属证据。"
  end
end

exit Diagnostic.new.run if $PROGRAM_NAME == __FILE__
