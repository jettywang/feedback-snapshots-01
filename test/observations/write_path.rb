# Reproducible observation harness for Representable's write (deserialization) path.
#
# Run from the repository root:
#   BUNDLE_FROZEN=true .feedback/bundle-env exec ruby -Ilib test/observations/write_path.rb
#
# It does not modify lib/. It prepends tracing to the real pipeline functions and
# replaces Representable::SetValue with a recording wrapper (the same proc used by
# both the pipeline and OverwriteOnNil).

require "representable"
require "representable/hash"

class BusinessError < StandardError; end

module Trace
  class << self
    attr_reader :counts, :events

    def reset!
      @counts = Hash.new(0)
      @events = []
    end

    def count(key)
      @counts[key] += 1
    end

    def event(kind, **data)
      @events << {kind: kind, seq: @events.length + 1}.merge(data)
    end

    def value(value)
      return "FragmentNotFound" if value.equal?(Representable::Binding::FragmentNotFound)
      return "Pipeline::Stop" if value.equal?(Representable::Pipeline::Stop)

      case value
      when nil then "nil"
      when Hash then "hash(#{value.keys.map(&:inspect).join(",")})"
      when Array then "array(len=#{value.length})"
      when String, Symbol, Integer, TrueClass, FalseClass then value.inspect
      else "#{value.class}(#{label(value)})"
      end
    end

    # Stable, per-run labels instead of raw object ids.
    def label(object)
      @labels ||= {}
      @sequences ||= Hash.new(0)
      @labels[object.object_id] ||= begin
        base = object.respond_to?(:observable_label) ? (object.observable_label || object.class.name) : object.class.name
        @sequences[base] += 1
        "#{base}##{@sequences[base]}"
      end
    end

    def known
      @known ||= {}
    end
  end
end

Trace.reset!

# --- wrap every real pipeline function; this reveals the compiled order. ---
module PipelineTrace
  def evaluate(block, input, options)
    name = Trace.known.fetch(block) { block.is_a?(Representable::Collect) ? "Collect" : "custom" }
    binding = options[:binding]
    key = "fn:#{name}/#{binding&.name}"
    Trace.count(key)
    Trace.count("fn:#{name}*")
    receiver = binding && binding.send(:exec_context, options)
    Trace.event(:enter, function: name, binding: binding&.name,
                input: Trace.value(input), fragment: Trace.value(options[:fragment]),
                doc: Trace.value(options[:doc]), as: options[:as].inspect,
                receiver: receiver && Trace.label(receiver))
    result = super
    Trace.event(:exit, function: name, binding: binding&.name, result: Trace.value(result))
    result
  end
end
Representable::Pipeline.prepend(PipelineTrace)

# --- record option evaluations that happen outside the pipeline function list. ---
module OptionTrace
  WATCHED = [:if, :setter, :reader, :skip_parse, :instance, :class, :deserialize].freeze

  def evaluate_option(name, input, options)
    return super unless WATCHED.include?(name)

    receiver = exec_context(options)
    Trace.count("opt:#{name}/#{self.name}")
    Trace.count("opt:#{name}*")
    Trace.event(:option_enter, option: name, binding: self.name,
                input: Trace.value(input), fragment: Trace.value(options[:fragment]),
                doc: Trace.value(options[:doc]), receiver: Trace.label(receiver))
    result = super
    Trace.event(:option_exit, option: name, binding: self.name, result: Trace.value(result))
    result
  end
end
Representable::Binding.prepend(OptionTrace)

# --- wrap the single write primitive used by the pipeline and by OverwriteOnNil. ---
ORIGINAL_SET_VALUE = Representable::SetValue
Representable.send(:remove_const, :SetValue)
Representable::SetValue = ->(input, options) do
  binding = options[:binding]
  receiver = binding.send(:exec_context, options)
  Trace.count("SetValue/#{binding.name}")
  Trace.count("SetValue*")
  Trace.event(:write, via: "SetValue", binding: binding.name,
              receiver: Trace.label(receiver), value: Trace.value(input), setter: binding.setter)
  ORIGINAL_SET_VALUE.(input, options)
end

# --- name the real functions for readable traces. ---
{
  Representable::Stop => "Stop",
  Representable::StopOnExcluded => "StopOnExcluded",
  Representable::If => "If",
  Representable::AssignAs => "AssignAs",
  Representable::AssignName => "AssignName",
  Representable::Reader => "Reader",
  Representable::ReadFragment => "ReadFragment",
  Representable::Default => "Default",
  Representable::StopOnNotFound => "StopOnNotFound",
  Representable::OverwriteOnNil => "OverwriteOnNil",
  Representable::AssignFragment => "AssignFragment",
  Representable::SkipParse => "SkipParse",
  Representable::CreateObject::Class => "CreateObject::Class",
  Representable::CreateObject::Instance => "CreateObject::Instance",
  Representable::Deserialize => "Deserialize",
  Representable::ParseFilter => "ParseFilter",
  Representable::Setter => "Setter",
  ORIGINAL_SET_VALUE => "SetValue(original)",
  Representable::SetValue => "SetValue",
  Representable::Prepare => "Prepare",
  Representable::Decorate => "Decorate",
}.each { |object, name| Trace.known[object] = name }
Trace.known[Representable::Populator::FindOrInstantiate] = "Populator::FindOrInstantiate"

# --- target objects record every actual writer invocation. ---
module WriteProbe
  def target_write(field, old, new)
    Trace.count("target_write/#{field}")
    Trace.count("target_write*")
    Trace.event(:target_write, receiver: Trace.label(self), field: field,
                old: Trace.value(old), new: Trace.value(new))
    new
  end
end

class Record
  include WriteProbe

  attr_reader :title, :body, :status, :nickname, :handle, :profile

  def initialize(label:, title: "OLD", body: "OLD", status: "OLD", nickname: "KEEP",
                 handle: "KEEP", profile: nil)
    @observable_label = label
    @title, @body, @status = title, body, status
    @nickname, @handle, @profile = nickname, handle, profile
  end

  def observable_label; @observable_label; end

  def title=(v);    old = @title;    target_write(:title, old, v);    @title = v;    end
  def body=(v);     old = @body;     target_write(:body, old, v);     @body = v;     end
  def status=(v);   old = @status;   target_write(:status, old, v);   @status = v;   end
  def nickname=(v); old = @nickname; target_write(:nickname, old, v); @nickname = v; end
  def handle=(v);   old = @handle;   target_write(:handle, old, v);   @handle = v;   end
  def profile=(v);  old = @profile;  target_write(:profile, old, v);  @profile = v;  end

  def state
    {title: @title, body: @body, status: @status, nickname: @nickname, handle: @handle,
     profile: @profile ? {identity: Trace.label(@profile), name: @profile.name, role: @profile.role} : nil}
  end
end

class ProfileRecord
  include WriteProbe

  attr_reader :name, :role

  def initialize(label: nil, name: "OLD", role: "OLD")
    @observable_label = label
    @name, @role = name, role
  end

  def observable_label; @observable_label; end

  def name=(v); old = @name; target_write(:name, old, v); @name = v; end
  def role=(v); old = @role; target_write(:role, old, v); @role = v; end

  def state
    {identity: Trace.label(self), name: @name, role: @role}
  end
end

# --- the representer used for the observations. ---
class MusicDoc
  def self.representer(allow_nickname: false, keep_nickname: false, nested_name: :write,
                       nested_role_raises: false, nested_name_raises: false, nested_instance: false)
    Module.new do
      include Representable
      include Representable::Hash

      property :title
      property :body,   default: "DFLT"
      property :status, render_nil: true

      property :nickname,
               if: ->(options) { options[:user_options][:allow_nickname] },
               setter: ->(input:, **) {
                 keep_nickname ? nickname : self.nickname = "SET:#{input}"
               }

      property :handle, setter: ->(input:, **) {
        self.handle = "SET:#{input}"
      }

      profile_options = nested_instance ? {instance: ->(options) { options[:represented].profile }} : {class: ProfileRecord}
      property :profile, **profile_options do
        property :name, setter: ->(input:, **) {
          raise BusinessError, "name rejected: #{input.inspect}" if nested_name_raises
          self.name = (nested_name == :keep ? name : input)
        }
        property :role, setter: ->(input:, **) {
          raise BusinessError, "role rejected: #{input.inspect}" if nested_role_raises
          self.role = input
        }
      end
    end
  end
end

RESULTS = {}

def logical(state)
  profile = state[:profile] && state[:profile].slice(:name, :role)
  state.reject { |key, _| key == :profile }.merge(profile: profile)
end

def scenario(name, input, doc: nil, **representer_options)
  Trace.reset!
  doc ||= Record.new(label: "doc", profile: ProfileRecord.new(label: "profile"))
  doc.extend(MusicDoc.representer(**representer_options))
  before = doc.state
  error = nil
  begin
    doc.from_hash(input, user_options: {allow_nickname: representer_options.fetch(:allow_nickname, false)})
  rescue => exception
    error = "#{exception.class}: #{exception.message}"
  end
  after = doc.state
  write_events = Trace.events.select { |event| event[:kind] == :target_write }
  reads = Trace.events.select { |event| event[:kind] == :exit && event[:function] == "ReadFragment" }
                      .map { |event| "#{event[:binding]}=#{event[:result]}" }
  decisions = Trace.events.select { |event| event[:kind] == :option_exit && event[:option] == :if }
                         .map { |event| "if(#{event[:binding]})=#{event[:result]}" }

  puts "\nCASE #{name}"
  puts "  input      : #{input.inspect}"
  puts "  before     : #{before.inspect}"
  puts "  after      : #{after.inspect}"
  puts "  error      : #{error.inspect}"
  puts "  read result: #{reads.inspect}"
  puts "  decisions  : #{decisions.inspect}"
  puts "  receiver(s): #{write_events.map { |event| event[:receiver] }.uniq.inspect}"
  puts "  writes     : #{write_events.map { |event| "#{event[:receiver]}.#{event[:field]} #{event[:old]}->#{event[:new]}" }.inspect}"
  puts "  counts     : #{Trace.counts.sort.select { |key, _| key =~ /opt:(if|setter)|SetValue\// }.to_h.inspect}"
  gate_functions = %w[fn:StopOnExcluded/ fn:If/ fn:ReadFragment/ fn:Default/ fn:OverwriteOnNil/ fn:SkipParse/]
  gate = Trace.counts.sort.select { |key, _| gate_functions.any? { |prefix| key.start_with?(prefix) } }.to_h
  puts "  gate/read  : #{gate.inspect}"

  result = {name: name, before: before, after: after, error: error,
            writes: write_events, counts: Trace.counts.dup, events: Trace.events.dup}
  RESULTS[name] = result
  result
end

def compare(label, name_a, name_b)
  a, b = RESULTS.fetch(name_a), RESULTS.fetch(name_b)
  reads = lambda do |result|
    result[:events].select { |event| event[:kind] == :exit && event[:function] == "ReadFragment" }
                   .map { |event| "#{event[:binding]}=#{event[:result]}" }
  end
  decisions = lambda do |result|
    result[:events].select { |event| event[:kind] == :option_exit && event[:option] == :if }
                   .map { |event| "if(#{event[:binding]})=#{event[:result]}" }
  end
  receivers = lambda do |result|
    result[:writes].map { |event| "#{event[:receiver]}.#{event[:field]} #{event[:old]}->#{event[:new]}" }
  end

  puts "\nCOMPARE #{label}"
  puts "  #{name_a} final: #{a[:after].inspect}"
  puts "  #{name_b} final: #{b[:after].inspect}"
  puts "  same representation values: #{logical(a[:after]) == logical(b[:after])}"
  puts "  #{name_a} reads/decisions: #{reads.(a).inspect} / #{decisions.(a).inspect}"
  puts "  #{name_b} reads/decisions: #{reads.(b).inspect} / #{decisions.(b).inspect}"
  puts "  #{name_a} writes: #{receivers.(a).inspect}"
  puts "  #{name_b} writes: #{receivers.(b).inspect}"
end

puts "=" * 96
puts "A. SHORT INPUT: missing field, explicit null, default value"
puts "=" * 96
scenario("A1 missing (all fields absent)", {})
scenario("A2 explicit null", {"title" => nil, "body" => nil, "status" => nil})
scenario("A3 explicit empty string", {"title" => "", "body" => ""})
scenario("A4 explicit value equal to the default", {"body" => "DFLT"})
puts "\n#{Trace.known.empty? ? "" : ""}"

puts "=" * 96
puts "B. LEGAL CASES: conditional skip / setter keeps the original value"
puts "=" * 96
scenario("B1 nickname present, :if false (gate skip)", {"nickname" => "N2"}, allow_nickname: false)
scenario("B2 nickname present, :if true, setter keeps old value", {"nickname" => "N2"},
         allow_nickname: true, keep_nickname: true)
scenario("B3 nickname present, :if true, setter writes", {"nickname" => "N2"},
         allow_nickname: true, keep_nickname: false)
scenario("B4 nested name present, setter keeps old value", {"profile" => {"name" => "PNEW", "role" => "R2"}},
         nested_name: :keep)
scenario("B5 nested name absent, role written", {"profile" => {"role" => "R2"}})
scenario("B6 nested name written", {"profile" => {"name" => "PNEW", "role" => "R2"}}, nested_name: :write)

scenario("B8 explicit null with custom setter and :if true", {"nickname" => nil}, allow_nickname: true)
scenario("B9 explicit null with skip_parse and default", {"body" => nil})

puts "=" * 96
puts "B7. IN-PLACE REUSE (:instance) AND PARTIAL COMMIT"
puts "=" * 96
scenario("B7a reuse, name kept + role written", {"profile" => {"name" => "PNEW", "role" => "R2"}},
         nested_instance: true, nested_name: :keep)
scenario("B7b reuse, role rejects after name written", {"profile" => {"name" => "NEW", "role" => "BOOM"}},
         nested_instance: true, nested_role_raises: true)

puts "=" * 96
puts "C. NESTED CALLBACK RAISES A BUSINESS ERROR"
puts "=" * 96
scenario("C1 nested name rejects input", {"title" => "T2", "profile" => {"name" => "BOOM", "role" => "R2"}},
         nested_name_raises: true)
scenario("C2 nested role rejects after name was written",
         {"title" => "T2", "profile" => {"name" => "NEW", "role" => "BOOM"}},
         nested_role_raises: true)
scenario("C3 sibling title already written, nested rejects", {"title" => "T2", "profile" => {"name" => "BOOM"}},
         nested_name_raises: true)

puts "=" * 96
puts "D. PARSED PIPELINE ORDER (compiled from the real Binding)"
puts "=" * 96
rep = MusicDoc.representer(allow_nickname: true, keep_nickname: true)
binding = Representable::Hash::Binding.build(rep.definitions.get(:nickname))
pipeline = binding.send(:parse_pipeline, {}, {})
puts "nickname parse pipeline: #{pipeline.map { |function| Trace.known.fetch(function, "custom") }.inspect}"


puts "=" * 96
puts "E. SAME FINAL REPRESENTATION, DIFFERENT PATH"
puts "=" * 96
compare("A1 absent+default vs A4 explicit default value", "A1 missing (all fields absent)", "A4 explicit value equal to the default")
compare("B1 gate skip vs B2 setter keeps old value", "B1 nickname present, :if false (gate skip)", "B2 nickname present, :if true, setter keeps old value")
compare("B4 new object vs B7a reused object", "B4 nested name present, setter keeps old value", "B7a reuse, name kept + role written")
compare("C1 abort at first nested field vs C2/7b abort after a committed write", "C3 sibling title already written, nested rejects", "C2 nested role rejects after name was written")
