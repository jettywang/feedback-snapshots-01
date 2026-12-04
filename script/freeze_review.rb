# frozen_string_literal: true

# Security review: what does `freeze` on a Dry::Container actually guarantee?
#
# Re-runnable decision table. It walks the full lifecycle:
#   register -> first resolve -> freeze -> dup / fresh isolated container
#   -> maintenance writes (register/merge/decorate) -> resolve again,
# while a normal service keeps reading the ORIGINAL container.
#
# Usage:
#   ruby script/freeze_review.rb
# (If the deprecated dry-core gem is absent, a tiny in-TMPDIR stub is used;
#  nothing in the repository is modified.)

require "fileutils"
require "tmpdir"

# dry-container 0.12 requires "dry/core" but only rescues NameError, not
# LoadError (lib/dry/container.rb:19). Provide a stub only when the gem is gone.
begin
  require "dry/core"
rescue LoadError
  stub_dir = File.join(Dir.tmpdir, "dry-container-review-stub")
  FileUtils.mkdir_p(File.join(stub_dir, "dry"))
  File.write(File.join(stub_dir, "dry", "core.rb"), <<~RUBY_STUB)
    module Dry
      module Core
      end
    end
  RUBY_STUB
  $LOAD_PATH.unshift(stub_dir)
end

$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))
require "dry/container"
require "dry/container/stub"

# A collaborator we can count constructions of, to observe on-demand build.
class Widget
  @built = 0
  class << self
    attr_accessor :built
  end

  def initialize
    self.class.built += 1
    @serial = self.class.built
  end

  attr_reader :serial
end

def line(label, value)
  printf("  %-44<l>s %<v>s\n", l: label, v: value.inspect)
end

def section(title)
  puts
  puts "== #{title} " + "=" * (70 - title.length)
end

# ---------------------------------------------------------------------------
# Step 1. Registration and first resolution on the original container
# ---------------------------------------------------------------------------
section("Step 1  register + first resolve, THEN freeze the original")

original = Dry::Container.new
original.register(:memo, memoize: true) { Widget.new }   # Item::Memoizable
original.register(:fresh) { Widget.new }                 # Item::Callable, proc
original.register(:plain, "static-value")                # Item::Callable, value

memo_item_before = original._container["memo"]
first = original.resolve(:memo)                          # one memory item taken

original.freeze

puts "constructions after one resolve + freeze:"
line("Widget.built", Widget.built)
line("original.frozen?", original.frozen?)
line("original._container.frozen?", original._container.frozen?)
line("second resolve returns same object?", original.resolve(:memo).equal?(first))
line("Widget.built after second memoized resolve", Widget.built)

# ---------------------------------------------------------------------------
# Step 2. What still CREATES objects after freeze (read path)
# ---------------------------------------------------------------------------
section("Step 2  object creation that survives freeze (no registration needed)")

before = Widget.built
a = original.resolve(:fresh)
b = original.resolve(:fresh)
line("two :fresh resolves equal?", a.equal?(b))
line("Widget.built delta from two :fresh resolves", Widget.built - before)

# Memoizable#call writes @memoized_item even after the container is frozen:
# the wrapper Item itself is never frozen.
late = Dry::Container.new
late.register(:lazy_memo, memoize: true) { Widget.new }
late.freeze
line("constructions while frozen, before first resolve", Widget.built)
late.resolve(:lazy_memo)
line("constructions after first resolve of frozen memo", Widget.built)
line("memo Item itself frozen?", late._container["lazy_memo"].frozen?)

# Resolver#each calls every item, so iteration also triggers construction.
iteration_target = Dry::Container.new
iteration_target.register(:iter, memoize: true) { Widget.new }
iteration_target.freeze
iteration_target.each { |_key, _value| }
line("Resolver#each materializes a memoized item?",
     !iteration_target._container["iter"].instance_variable_get(:@memoized_item).nil?)

# ---------------------------------------------------------------------------
# Step 3. The duplicate of the already-frozen, already-resolved container
# ---------------------------------------------------------------------------
section("Step 3  dup of the frozen container")

copy = original.dup

line("copy.frozen? (dup always unfreezes)", copy.frozen?)
line("copy._container.frozen?", copy._container.frozen?)
line("registry Hash shared with original?", copy._container.equal?(original._container))
line("memo Item wrapper shared?", copy._container["memo"].equal?(memo_item_before))
line("already-materialized instance shared?", copy.resolve(:memo).equal?(first))

# A fresh, isolated container for contrast
section("Step 4  brand-new isolated container")

fresh_container = Dry::Container.new
line("fresh.frozen?", fresh_container.frozen?)
line("fresh shares registry with original?", fresh_container._container.equal?(original._container))
line("fresh has any keys?", fresh_container.keys.any?)

# clone keeps the frozen state and the exact same registry Hash (mixin.rb:343)
section("Step 5  clone of the frozen container")

cloned = original.clone
line("cloned.frozen?", cloned.frozen?)
line("registry Hash shared (clone of frozen)?", cloned._container.equal?(original._container))

# ---------------------------------------------------------------------------
# Step 6. Allowed maintenance operations: which side absorbs the mutation?
# ---------------------------------------------------------------------------
section("Step 6  maintenance writes and where they land")

copy.register(:added_by_copy, "only-in-copy")
line("copy keys include new key?", copy.key?(:added_by_copy))
line("original sees the copy's new key?", original.key?(:added_by_copy))
line("original still frozen?", original.frozen?)

copy.merge(fresh_container)
line("merge into unfrozen copy works", copy.key?(:added_by_copy))

frozen_register = begin
  original.register(:rejected, 1)
  false
rescue FrozenError
  true
end
line("register on frozen original raises FrozenError?", frozen_register)

frozen_merge = begin
  original.merge(Dry::Container.new)
  false
rescue FrozenError
  true
end
line("merge on frozen original raises FrozenError?", frozen_merge)

frozen_decorate = begin
  original.decorate(:memo, with: Class.new)
  false
rescue FrozenError
  true
end
line("decorate on frozen original raises FrozenError?", frozen_decorate)

# decorate on the copy swaps the wrapper inside the COPY hash only.
wrapper_before = original._container["memo"]
copy.decorate(:memo, with: Class.new { def initialize(inner); @inner = inner; end })
line("original wrapper untouched after copy decorate?",
     original._container["memo"].equal?(wrapper_before))
line("copy wrapper replaced?", !copy._container["memo"].equal?(wrapper_before))
line("original still resolves the original memo instance?",
     original.resolve(:memo).equal?(first))

# ---------------------------------------------------------------------------
# Step 7. A normal service keeps reading the original the whole time
# ---------------------------------------------------------------------------
section("Step 7  long-lived service reading the original throughout")

service = Object.new
service.define_singleton_method(:read) { |key| original.resolve(key) }

line("service reads :memo identity stable?", service.read(:memo).equal?(first))
line("service cannot see copy-only key?", !original.key?(:added_by_copy))
line("service still served while copy is mutated", service.read(:plain) == "static-value")

# ---------------------------------------------------------------------------
# Step 8. Stubs: a second, separately-mutable table (test-only API)
# ---------------------------------------------------------------------------
section("Step 8  enable_stubs! edge cases")

stubbed = Dry::Container.new
stubbed.register(:k, "real")
stubbed.enable_stubs!
stubbed.stub(:k, "pre-warm")   # materialize @_stubs before freeze
stubbed.unstub(:k)
stubbed.freeze

stub_hash = stubbed.instance_variable_get(:@_stubs)
line("@_stubs frozen after container freeze?", stub_hash.frozen?)
stubbed.stub(:k, "overridden-while-frozen")
line("stub overrides resolve on a frozen container?", stubbed.resolve(:k) == "overridden-while-frozen")
stubbed.unstub(:k)
line("unstub restores real value?", stubbed.resolve(:k) == "real")

# dup drops the singleton Stub methods but shallow-copies the @_stubs table
stub_copy = stubbed.dup
line("dup keeps #stub method (extend is singleton-only)?", stub_copy.respond_to?(:stub))
line("dup still shares the @_stubs table?",
     stub_copy.instance_variable_get(:@_stubs).equal?(stub_hash))

# clone keeps the method and the shared table, so its stub write reaches the original
stub_clone = stubbed.clone
stub_clone.stub(:k, "clone-write")
line("clone's stub write is visible through original?", stubbed.resolve(:k) == "clone-write")
stub_clone.unstub(:k)

# Without pre-warming, freeze blocks the lazy ivar creation outright
cold = Dry::Container.new
cold.register(:k, "real")
cold.enable_stubs!
cold.freeze
cold_stub = begin
  cold.stub(:k, "x")
  false
rescue FrozenError
  true
end
line("stub without pre-warm after freeze raises FrozenError?", cold_stub)

# ---------------------------------------------------------------------------
# Decision table summary
# ---------------------------------------------------------------------------
section("Decision table for deployers")

rows = [
  # phase, action, frozen? alone, what you must additionally inspect
  ["register",        "new key accepted until freeze",
   "sufficient pre-freeze", "registry Hash frozen? after freeze"],
  ["first resolve",   "memoized instance built lazily",
   "frozen? says nothing",  "@memoized_item nil? inside the Item"],
  ["freeze",          "freeze freezes self + @_container only",
   "incomplete",            "Item wrappers, @_stubs stay mutable"],
  ["post-freeze read","proc/memo items still construct objects",
   "invisible to frozen?",  "construction counter / object identity"],
  ["dup",             "unfrozen copy, new Hash, shared Items",
   "frozen? flips to false","Item.equal? and @memoized_item identity"],
  ["clone (frozen)",  "stays frozen, reuses the same Hash",
   "frozen? true but shared","_container.equal?(original._container)"],
  ["register/merge",  "rejected on original, allowed on copy",
   "works for registry ops","writes land in copy Hash, never original"],
  ["decorate",        "copy-only wrapper swap",
   "not enough",            "wrapper object_id on each side"],
  ["stubs",           "separate @_stubs table, not frozen",
   "frozen? misleading",    "@_stubs.frozen? + ivar defined before freeze"],
]

printf("  %-17s %-34s %-22s %s\n", "phase", "behavior", "frozen? check", "extra state to review")
puts "  " + "-" * 108
rows.each { |r| printf("  %-17s %-34s %-22s %s\n", *r) }

puts
puts "Bottom line: frozen? only reports the object/Hash flag. A review must also"
puts "check Item wrapper identity, memoized-instance materialization, and the"
puts "separate @_stubs table, because reads keep constructing and copies share state."
