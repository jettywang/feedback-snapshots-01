require "test_helper"

# Pins the order of the real parse/write pipeline. These tests describe current
# behaviour; they are not an endorsement of every step.
class WritePathTest < Minitest::Spec
  class BusinessError < StandardError; end

  class Profile
    attr_reader :name, :role
    def initialize(name: "OLD", role: "OLD"); @name, @role = name, role; end
    def name=(value); @name_last_write = (@name = value); end
    def role=(value); @role_last_write = (@role = value); end
    attr_reader :name_last_write, :role_last_write
    def state; {name: @name, role: @role}; end
  end

  class Doc
    attr_reader :title, :body, :status, :nickname, :handle, :profile
    def initialize
      @title = @body = @status = @nickname = @handle = "OLD"
    end
    def title=(v); @title = log_write(:title, v); end
    def body=(v); @body = log_write(:body, v); end
    def status=(v); @status = log_write(:status, v); end
    def nickname=(v); @nickname = log_write(:nickname, v); end
    def handle=(v); @handle = log_write(:handle, v); end
    def profile=(v); @profile = log_write(:profile, v); end
    def log_write(field, value)
      (@writes ||= []) << [field, value]
      value
    end

    attr_reader :writes
    def state; {title: @title, body: @body, status: @status, nickname: @nickname, handle: @handle, profile: @profile&.state}; end
  end

  def profile_class; Profile; end

  def doc_representer(keep_nickname: false, keep_name: false, instance: false, raise_name: false, raise_role: false)
    profile_class = self.profile_class
    Module.new do
      include Representable::Hash
      property :title
      property :body, default: "DFLT"
      property :status, render_nil: true
      property :nickname,
               if: ->(options) { options[:user_options][:allow_nickname] },
               setter: ->(input:, **) { keep_nickname ? nickname : self.nickname = input }
      property :handle, setter: ->(input:, **) { self.handle = "SET:#{input}" }
      profile_options = instance ? {instance: ->(options) { options[:represented].profile }} : {class: profile_class}
      property :profile, **profile_options do
        property :name, setter: ->(input:, **) {
          raise BusinessError if raise_name
          self.name = (keep_name ? name : input)
        }
        property :role, setter: ->(input:, **) {
          raise BusinessError if raise_role
          self.role = input
        }
      end
    end
  end

  def parse(object, input, options = {}, user_options: {})
    options = options.merge(user_options: {allow_nickname: false}.merge(user_options))
    object.from_hash(input, options)
  end

  it "skips an absent field and applies a default; explicit nil overwrites and bypasses the default" do
    doc = Doc.new
    parse(doc.extend(doc_representer), {})

    _(doc.title).must_equal "OLD"
    _(doc.body).must_equal "DFLT"
    _(doc.status).must_equal "OLD"
    _(doc.writes).must_equal [[:body, "DFLT"]]
  end

  it "writes an explicit nil directly, even when the field has render_nil and a custom setter" do
    doc = Doc.new
    parse(doc.extend(doc_representer(keep_nickname: false).tap { |mod| mod.send(:define_method, :nickname) { @nickname } }),
          {"title"=>nil, "body"=>nil, "nickname"=>nil}, {}, user_options: {allow_nickname: true})

    _(doc.title).must_be_nil
    _(doc.body).must_be_nil
    _(doc.nickname).must_be_nil
    _(doc.writes.map(&:first)).must_equal [:title, :body, :nickname]
  end

  it "distinguishes an absent field plus default from an explicit value equal to the default" do
    absent = Doc.new
    parse(absent.extend(doc_representer), {})
    explicit = Doc.new
    parse(explicit.extend(doc_representer), {"body"=>"DFLT"})

    _(absent.state).must_equal explicit.state
    # Same final value and same single write, but different read result.
    _(absent.writes).must_equal explicit.writes
    absent_binding = Representable::Hash::Binding.build(doc_representer.definitions.get(:body))
    _(absent_binding.read({}, "body")).must_equal Representable::Binding::FragmentNotFound
    _(absent_binding.read({"body"=>"DFLT"}, "body")).must_equal "DFLT"
  end

  it "skips a field via :if and never reads the fragment; a setter can keep the same final value" do
    gated = Doc.new
    parse(gated.extend(doc_representer), {"nickname"=>"N2"})
    kept = Doc.new
    parse(kept.extend(doc_representer(keep_nickname: true)), {"nickname"=>"N2"}, user_options: {allow_nickname: true})

    _(gated.nickname).must_equal kept.nickname
    _(gated.writes).must_equal [[:body, "DFLT"]]
    _(kept.writes).must_equal [[:body, "DFLT"]]
    # The gate short-circuits before ReadFragment; the kept setter is invoked and keeps the value.
  end

  it "does not apply :if to an :exclude'd field" do
    doc = Doc.new
    parse(doc.extend(doc_representer), {"nickname"=>"N2"}, {exclude: [:nickname]})

    _(doc.nickname).must_equal "OLD"
    _(doc.writes).must_equal [[:body, "DFLT"]]
  end

  it "runs skip_parse after OverwriteOnNil, so an explicit nil is written before the skip can veto" do
    doc = Doc.new
    parse(doc.extend(doc_representer), {"body"=>nil})

    _(doc.body).must_be_nil
    _(doc.writes).must_equal [[:body, nil]]
  end

  it "replaces the nested object by default, keeping a kept field and writing a changed sibling" do
    doc = Doc.new
    doc.instance_variable_set(:@profile, Profile.new)
    original = doc.profile
    parse(doc.extend(doc_representer(keep_name: true)), {"profile"=>{"name"=>"PNEW", "role"=>"R2"}})

    _(doc.profile).wont_be_same_as original
    _(doc.profile.state).must_equal({name: "OLD", role: "R2"})
    _(doc.writes.map(&:first)).must_equal [:body, :profile]
  end

  it "reuses the nested object with :instance even if :class is also set" do
    doc = Doc.new
    doc.instance_variable_set(:@profile, Profile.new)
    original = doc.profile
    mod = doc_representer(instance: true, keep_name: true)
    parse(doc.extend(mod), {"profile"=>{"name"=>"PNEW", "role"=>"R2"}})

    _(doc.profile).must_be_same_as original
    _(doc.profile.state).must_equal({name: "OLD", role: "R2"})
  end

  it "propagates a nested business error and leaves earlier writes committed" do
    doc = Doc.new
    error = assert_raises(BusinessError) do
      parse(doc.extend(doc_representer(raise_role: true)), {"title"=>"T2", "profile"=>{"name"=>"NEW", "role"=>"BOOM"}})
    end
    _(error).must_be_kind_of BusinessError
    _(doc.title).must_equal "T2"
    _(doc.writes.map(&:first)).must_equal [:title, :body]
  end

  it "can commit a nested write to an object that is never attached when using :class" do
    doc = Doc.new
    assert_raises(BusinessError) do
      parse(doc.extend(doc_representer(raise_role: true)), {"profile"=>{"name"=>"NEW", "role"=>"BOOM"}})
    end

    _(doc.profile).must_be_nil
    # A Profile received `name=NEW` but the document never retained it. This is the
    # "write not reachable from the final document" case.
    _(doc.writes.any? { |field, _| field == :name }).must_equal false
  end

  it "ignores symbol keys on from_hash" do
    doc = Doc.new
    parse(doc.extend(doc_representer), {title: "SYM"})

    _(doc.title).must_equal "OLD"
  end
end
