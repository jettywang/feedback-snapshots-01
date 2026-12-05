# frozen_string_literal: true
# Migration lab: turn a Mustache business section into a callable view helper.
# Every number below is produced by REAL Mustache rendering (lib in this repo).
$LOAD_PATH.unshift File.expand_path("../lib", __dir__)
require "mustache"
require "fileutils"

LAB_DIR   = File.expand_path(__dir__)
VIEW_DIR  = File.join(LAB_DIR, "views")
FileUtils.mkdir_p(VIEW_DIR)
# A real on-disk partial, used only by the default (file-based) partial resolver
# of the hash-entry Mustache, which has no subclass #partial override.
File.write(File.join(VIEW_DIR, "shared_partial.mustache"),
           "DISK-PARTIAL[flavor={{flavor}}]")

PARTIAL_SRC = "VIEW-PARTIAL[flavor={{flavor}}]"

def hr(title)
  puts
  puts "=" * 74
  puts title
  puts "-" * 74
end

# One view per project. The METHOD value of `flavor` is the view's own value;
# a pushed Hash frame may carry a SAME-NAMED but different `flavor`.
class LabView < Mustache
  attr_reader :trace, :helper_calls

  def initialize(project_label:, method_value:, memoize: false)
    super()
    @project_label = project_label
    @method_value  = method_value
    @memoize       = memoize
    @helper_calls  = 0
    @cache         = nil
    @trace         = []
  end

  # ---- the two same-named, different-value synthetic views ----------------
  def flavor
    @method_value
  end

  # Partial SOURCE is always resolved through the calling Mustache object.
  def partial(name)
    @trace << "partial(#{name.inspect}) -> resolved by #{@project_label} view object"
    PARTIAL_SRC
  end

  def context_snapshot(tag)
    ctx = context
    frames = ctx.instance_variable_get(:@stack).map { |f| frame_label(f) }
    { tag: tag, context_obj_id: ctx.object_id,
      stack_top_to_bottom: frames, flavor_resolved: ctx[:flavor] }
  end

  def frame_label(frame)
    if frame.is_a?(Mustache)
      "#<LabView #{@project_label}>"
    elsif frame.is_a?(Hash)
      "Hash#{frame.object_id}[flavor=#{frame[:flavor].inspect}]"
    else
      frame.inspect
    end
  end

  # Mode 1 EAGER: fully render the raw fragment with a context the HELER picks,
  # return a FINAL string (no mustache tags survive).
  def banner_eager
    proc do |raw|
      @helper_calls += 1
      chosen = { flavor: "HELPER-CHOSE-#{@project_label}" }
      out = render(raw, chosen)           # extra business read + nested render
      @trace << { mode: "eager", raw: raw, snapshot: context_snapshot("eager"),
                  helper_context: chosen, returned: out }
      out
    end
  end

  # Mode 2 PRESERVE RAW: keep unrendered source; engine re-renders via ctx.dup.
  # With memoize: cache the RESULT inside the lambda exactly like test/fixtures/lambda.rb.
  # NOTE: use `lambda` (not `proc`) so `return` is legal on the cached 2nd+ call.
  def banner_preserve
    lambda do |raw|
      return @cache if @memoize && @cache
      @helper_calls += 1
      kept = "PRESERVED{#{raw}}"
      @trace << { mode: @memoize ? "preserve(memoized)" : "preserve", raw: raw,
                  snapshot: context_snapshot("preserve"),
                  helper_context: nil, returned: kept }
      @cache = kept if @memoize
      kept
    end
  end

  # Mode 3 FALSE BRANCH: falsy section key -> body never evaluated.
  def banner_false
    nil
  end
end

def show(view)
  view.trace.each do |t|
    next unless t.is_a?(Hash)
    puts "  helper mode       : #{t[:mode]}"
    puts "  raw fragment in   : #{t[:raw].inspect}"
    t[:snapshot].each { |k, v| puts "  #{k.to_s.ljust(18)}: #{v.inspect}" }
    puts "  helper chose ctx  : #{t[:helper_context].inspect}" unless t[:helper_context].nil?
    puts "  text produced     : #{t[:returned].inspect}"
  end
  puts "  helper call count : #{view.helper_calls}"
  view.trace.each { |l| puts "   - #{l}" if l.is_a?(String) }
end

def tpl_for(mode)
  "BEFORE\n{{##{mode}}}\nBIZ flavor={{flavor}} ; {{> shared_partial}}\n{{/#{mode}}}\nAFTER\n"
end

# ===========================================================================
hr("0. Two same-named, different-value synthetic views")
view_a = LabView.new(project_label: "A", method_value: "A-VIEW-METHOD")
view_b = LabView.new(project_label: "B", method_value: "B-VIEW-METHOD")
puts "view A #flavor => #{view_a.flavor.inspect}"
puts "view B #flavor => #{view_b.flavor.inspect}"
puts "A pushed Hash can carry the SAME key flavor with a different value."

# ===========================================================================
hr("1. THREE CONTRASTS (view entry). Hash frame on top defines same key.")
colliding_hash = { flavor: "HASH-FRAME-VALUE" }

[
  ["1a EAGER  - helper renders raw with its own context", :banner_eager],
  ["1b PRESERVE RAW - engine re-renders returned text (ctx.dup)", :banner_preserve],
  ["1c FALSE BRANCH - section body skipped, helper never runs", :banner_false],
].each do |heading, mode|
  view = LabView.new(project_label: "A", method_value: "A-VIEW-METHOD")
  puts
  puts "### #{heading}"
  puts view.render(tpl_for(mode), colliding_hash).lines.map { |l| "   | #{l}" }.join
  show(view)
end

# ===========================================================================
hr("2. THE TWO ENTRY POINTS - which context / calling object each uses")

puts
puts "### 2a VIEW ENTRY: view.render(template, hash)  (subclass view)"
v2a = LabView.new(project_label: "A", method_value: "A-VIEW-METHOD")
puts v2a.render(tpl_for(:banner_preserve), colliding_hash)
      .lines.map { |l| "   | #{l}" }.join
show(v2a)
puts "  => section + partial both resolve flavor against the SAME context stack;"
puts "     nearest frame wins: Hash('HASH-FRAME-VALUE') shadows the view method."

puts
puts "### 2b HASH ENTRY: Mustache.render(template, hash)  (no subclass view)"
hash_only = {
  flavor: "HASH-FRAME-VALUE",
  banner_preserve: proc { |raw|
    @h_calls = (@h_calls || 0) + 1
    "PRESERVED{#{raw}}"
  },
}
# bare Mustache: default file-based partial resolver, pointed at VIEW_DIR
bare = Mustache.new
bare.template_path = VIEW_DIR
puts bare.render(tpl_for(:banner_preserve), hash_only)
      .lines.map { |l| "   | #{l}" }.join
puts "  helper call count : #{@h_calls}"
puts "  => helper is a bare Proc in the Hash; no LabView methods exist, and the"
puts "     partial is the generic Mustache file resolver (DISK-PARTIAL), not the"
puts "     subclass override (VIEW-PARTIAL). Same-named value comes only from Hash."
puts "  => with no template_path the same call silently renders the partial ''."

# ---- ctx.dup semantics used for the post-helper re-render -----------------
puts
puts "### 2c Context used for the post-helper re-render is ctx.dup"
probe = LabView.new(project_label: "A", method_value: "A-VIEW-METHOD")
probe.render("x", colliding_hash)                 # build a live context + frame
ctx = probe.context
dup = ctx.dup
puts "  original ctx object_id : #{ctx.object_id}"
puts "  dup      ctx object_id : #{dup.object_id}  (different object)"
puts "  @stack array identical?: #{ctx.instance_variable_get(:@stack).equal?(dup.instance_variable_get(:@stack))}"
puts "  dup flavor resolves to : #{dup[:flavor].inspect} (same values, shallow copy)"

# ===========================================================================
hr("3. REUSE ONE TEMPLATE INSTANCE across two projects")
shared = Mustache::Template.new(tpl_for(:banner_preserve))
puts "shared Mustache::Template object_id: #{shared.object_id} (identical for A & B)"
[
  ["PROJECT A", LabView.new(project_label: "A", method_value: "A-VIEW-METHOD"),
   { flavor: "A-HASH-FRAME" }],
  ["PROJECT B", LabView.new(project_label: "B", method_value: "B-VIEW-METHOD"),
   { flavor: "B-HASH-FRAME" }],
].each do |label, view, frame|
  puts
  puts "### #{label}"
  puts view.render(shared, frame).lines.map { |l| "   | #{l}" }.join
  show(view)
end

puts
puts "### 3b Same projects, but NO colliding hash -> the view method value wins"
[
  ["PROJECT A", LabView.new(project_label: "A", method_value: "A-VIEW-METHOD")],
  ["PROJECT B", LabView.new(project_label: "B", method_value: "B-VIEW-METHOD")],
].each do |label, view|
  puts "  #{label}: #{view.render(shared, unrelated: 1).inspect}"
end

# ===========================================================================
hr("4. REPEATED CALLS - does the real business helper run more than once?")
puts
puts "### 4a No memoization: same view rendered 3 times"
nm = LabView.new(project_label: "A", method_value: "A-VIEW-METHOD")
3.times { nm.render(tpl_for(:banner_preserve), colliding_hash) }
puts "  helper body executions after 3 renders: #{nm.helper_calls} (a fresh Proc each render)"

puts
puts "### 4b Memoized Proc (fixture/lambda.rb pattern): same view rendered 3 times"
mm = LabView.new(project_label: "A", method_value: "A-VIEW-METHOD", memoize: true)
3.times { mm.render(tpl_for(:banner_preserve), colliding_hash) }
puts "  helper body executions after 3 renders: #{mm.helper_calls} (cached Proc reused)"

puts
puts "### 4c Within ONE render: re-rendering the returned text does NOT re-call it"
once = LabView.new(project_label: "A", method_value: "A-VIEW-METHOD")
once.render(tpl_for(:banner_preserve), colliding_hash)
puts "  helper body executions for one render: #{once.helper_calls} (section Proc once; ctx.dup render is separate)"

puts
puts "### 4d Multiple occurrences of the section in ONE template = one call each"
multi = LabView.new(project_label: "A", method_value: "A-VIEW-METHOD")
multi.render(tpl_for(:banner_preserve) + tpl_for(:banner_preserve), colliding_hash)
puts "  helper body executions with 2 sections: #{multi.helper_calls} (per occurrence, no framework dedup)"

# ===========================================================================
hr("5. SAME FINAL STRING != SAME CALL CHAIN")
tpl_plain = "result=[{{#x}}{{flavor}}{{/x}}]"
eager = LabView.new(project_label: "A", method_value: "A-VIEW-METHOD")
eager.define_singleton_method(:x) { proc { |raw| render(raw, flavor: "SAME") } }
preserve = LabView.new(project_label: "A", method_value: "A-VIEW-METHOD")
preserve.define_singleton_method(:x) { proc { |raw| raw } }
o1 = eager.render(tpl_plain, flavor: "SAME")
o2 = preserve.render(tpl_plain, flavor: "SAME")
puts "  eager output    : #{o1.inspect}"
puts "  preserve output : #{o2.inspect}"
puts "  byte-equal?     : #{o1 == o2}"
puts "  chains differ: eager ran an extra view#render with a helper-chosen context;"
puts "  preserve only returned raw source and let the engine resolve via ctx.dup."

# ===========================================================================
hr("6. LAMBDA CONTRACT - default dynamic vs static_lambdas (migration precondition)")
src = "{{#seg}}raw-{{flavor}}-tag{{/seg}}"
dynamic_arg = nil
dynamic = Mustache.new
dynamic[:flavor] = "DYN"
# Return a NEW tag to prove whether the engine re-renders the helper's output.
dynamic[:seg] = proc { |text| dynamic_arg = text; "GOT[#{text}]+{{flavor}}" }
static_arg = nil
static = Mustache.new(static_lambdas: true)
static[:flavor] = "STA"
static[:seg] = proc { |text| static_arg = text; "GOT[#{text}]+{{flavor}}" }
dout = dynamic.render(src)
sout = static.render(src)
puts "  dynamic helper ARG : #{dynamic_arg.inspect}  (unrendered raw source)"
puts "  static  helper ARG : #{static_arg.inspect}  (already rendered text)"
puts "  default dynamic out : #{dout.inspect}"
puts "  static_lambdas out  : #{sout.inspect}  (new {{flavor}} left as literal -> not re-rendered)"
puts "  => default dynamic: receives UNRENDERED raw, return IS re-rendered (migration target)."
puts "  => static: receives PRE-RENDERED text, return is NOT re-rendered (incompatible contract)."
