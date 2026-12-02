require "json"
require "test_helper"

# Scenario: a composite ("app") API renders a batch of related objects through
# Representable. Every relation is checked against per-app access approval, but
# pagination stays on the existing cursor contract: the page window and the
# visibility set are two independent facts.
class AccessWindowCursorTest < Minitest::Spec
  # Plain model so we can observe which getters Representable actually calls.
  Association = Struct.new(:id, :app_id, :label, keyword_init: true)

  class AppPage
    attr_reader :app_id, :cursor, :next_cursor

    def initialize(app_id:, window:, cursor:, next_cursor:)
      @app_id      = app_id
      @window      = window
      @cursor      = cursor
      @next_cursor = next_cursor
    end

    # The getter always exposes the full page window, never the filtered set.
    def associations
      AssociationGetter.calls << [@app_id, @cursor, @window.map(&:id)]
      @window
    end
  end

  # Records the collection-level getter invocations (app, cursor, raw window ids).
  module AssociationGetter
    @calls = []
    class << self
      attr_accessor :calls
    end
  end

  # Two approval sets, keyed by app. An id is either approved or hidden.
  class AccessRegistry
    def initialize(approvals = {})
      @approvals = approvals
      @checks    = []
    end

    def approve?(app_id, association_id)
      @checks << [app_id, association_id]
      @approvals.fetch(app_id, []).include?(association_id)
    end

    attr_reader :checks

    def grant!(app_id, association_id)
      (@approvals[app_id] ||= []) << association_id
    end

    def revoke!(app_id, association_id)
      @approvals.fetch(app_id, []).delete(association_id)
    end
  end

  # Raising policy: a hidden relation must not silently render, nor abort the page
  # unless the caller chooses not to rescue.
  class RaisingRegistry < AccessRegistry
    class AccessDenied < StandardError; end
  end

  module AssociationRepresenter
    include Representable::Hash

    property :id
    property :label
  end

  # Per-relation access check: the option sits on the collection, so Representable
  # evaluates it once per window element (with that element as :input).
  DenyUnlessApproved = ->(options) {
    input, user_options = options[:input], options[:user_options]
    !user_options[:access].approve?(input.app_id, input.id)
  }

  module AppPageRepresenter
    include Representable::Hash

    property :app_id,     as: :app
    property :cursor
    property :next_cursor

    collection :associations,
               getter: ->(options) { represented.associations },
               extend: AssociationRepresenter,
               skip_render: DenyUnlessApproved
  end

  # Two ordinary pages, each with a window of three associations.
  let(:page_one) do
    AppPage.new(
      app_id: "app-1",
      window: [
        Association.new(id: "a-1", app_id: "app-1", label: "one"),
        Association.new(id: "a-2", app_id: "app-1", label: "two"),
        Association.new(id: "a-3", app_id: "app-1", label: "three"),
      ],
      cursor: "cursor-0",
      next_cursor: "cursor-3",
    )
  end

  let(:page_two) do
    AppPage.new(
      app_id: "app-1",
      window: [
        Association.new(id: "a-4", app_id: "app-1", label: "four"),
        Association.new(id: "a-5", app_id: "app-1", label: "five"),
        Association.new(id: "a-6", app_id: "app-1", label: "six"),
      ],
      cursor: "cursor-3",
      next_cursor: nil,
    )
  end

  let(:other_app_page) do
    AppPage.new(
      app_id: "app-2",
      window: [
        Association.new(id: "b-1", app_id: "app-2", label: "alpha"),
        Association.new(id: "b-2", app_id: "app-2", label: "beta"),
      ],
      cursor: "cursor-0",
      next_cursor: nil,
    )
  end

  # Approval set A: page one partially visible, page two fully hidden.
  let(:approval_a) { AccessRegistry.new("app-1" => %w[a-1 a-3]) }

  # Approval set B: different slice of the same windows.
  let(:approval_b) { AccessRegistry.new("app-1" => %w[a-2 a-4]) }

  def render_page(page, access, representer: AppPageRepresenter)
    page.extend(representer).to_hash(user_options: {access: access})
  end

  before do
    AssociationGetter.calls.clear
  end

  describe "getter contract" do
    it "calls the collection getter once with the full raw window" do
      render_page(page_one, approval_a)

      _(AssociationGetter.calls).must_equal [["app-1", "cursor-0", %w[a-1 a-2 a-3]]]
    end

    it "keeps calling the getter per page regardless of visibility" do
      render_page(page_one, AccessRegistry.new)
      render_page(page_two, AccessRegistry.new)

      _(AssociationGetter.calls).must_equal [
        ["app-1", "cursor-0", %w[a-1 a-2 a-3]],
        ["app-1", "cursor-3", %w[a-4 a-5 a-6]],
      ]
    end

    it "runs one access check per window element, including hidden ones" do
      render_page(page_one, approval_a)

      _(approval_a.checks).must_equal [
        ["app-1", "a-1"], ["app-1", "a-2"], ["app-1", "a-3"],
      ]
    end
  end

  describe "visible entries are approved identifiers only" do
    it "renders only approved associations on page one" do
      doc = render_page(page_one, approval_a)

      _(doc["associations"]).must_equal [
        {"id" => "a-1", "label" => "one"},
        {"id" => "a-3", "label" => "three"},
      ]
      _(doc["associations"].map { |fragment| fragment["id"] }).must_equal %w[a-1 a-3]
    end

    it "allows an empty partial result while page metadata stays intact" do
      doc = render_page(page_two, approval_a)

      _(doc["associations"]).must_equal []
      _(doc["app"]).must_equal "app-1"
      _(doc["cursor"]).must_equal "cursor-3"
      _(doc["next_cursor"]).must_be_nil
    end

    it "scopes approvals per app" do
      doc = render_page(
        other_app_page,
        AccessRegistry.new("app-1" => %w[b-1], "app-2" => %w[b-2]),
      )

      _(doc["associations"].map { |fragment| fragment["id"] }).must_equal %w[b-2]
      _(doc["app"]).must_equal "app-2"
    end

    it "produces the same filtering when the hash document is serialized to JSON" do
      doc  = render_page(page_one, approval_a)
      json = JSON.generate(doc)

      _(doc["associations"].map { |fragment| fragment["id"] }).must_equal %w[a-1 a-3]
      _(JSON.parse(json)["associations"].map { |fragment| fragment["id"] }).must_equal %w[a-1 a-3]
    end
  end

  describe "cursor contract is independent of the visibility set" do
    it "bases next_cursor on the raw window, not on rendered entries" do
      doc = render_page(page_one, approval_a)

      # Two visible entries, but the cursor still points past all three window items.
      _(doc["cursor"]).must_equal "cursor-0"
      _(doc["next_cursor"]).must_equal "cursor-3"
      _(doc["associations"].size).must_equal 2
    end

    it "advances through both pages using the existing cursors after filtering" do
      first  = render_page(page_one, approval_b)
      second = render_page(page_two, approval_b)

      _(first["next_cursor"]).must_equal second["cursor"]
      _(second["next_cursor"]).must_be_nil
      _(first["associations"].map { |fragment| fragment["id"] }).must_equal %w[a-2]
      _(second["associations"].map { |fragment| fragment["id"] }).must_equal %w[a-4]
    end

    it "does not shrink the window when nothing is visible" do
      render_page(page_one, AccessRegistry.new)

      _(AssociationGetter.calls).must_equal [["app-1", "cursor-0", %w[a-1 a-2 a-3]]]
    end
  end

  describe "switching access qualification" do
    it "changes only the visible set between the two approval sets" do
      under_a = render_page(page_one, approval_a)
      under_b = render_page(page_one, approval_b)

      _(under_a["associations"].map { |fragment| fragment["id"] }).must_equal %w[a-1 a-3]
      _(under_b["associations"].map { |fragment| fragment["id"] }).must_equal %w[a-2]

      # Window and cursors are identical facts across the two decisions.
      _(under_a["cursor"]).must_equal under_b["cursor"]
      _(under_a["next_cursor"]).must_equal under_b["next_cursor"]
      _(AssociationGetter.calls).must_equal [
        ["app-1", "cursor-0", %w[a-1 a-2 a-3]],
        ["app-1", "cursor-0", %w[a-1 a-2 a-3]],
      ]
    end

    it "picks up grants and revokes on the next render without changing the window" do
      access = AccessRegistry.new("app-1" => %w[a-1])

      before = render_page(page_one, access)
      access.grant!("app-1", "a-2")
      after_grant = render_page(page_one, access)
      access.revoke!("app-1", "a-1")
      after_revoke = render_page(page_one, access)

      _(before["associations"].map { |fragment| fragment["id"] }).must_equal %w[a-1]
      _(after_grant["associations"].map { |fragment| fragment["id"] }).must_equal %w[a-1 a-2]
      _(after_revoke["associations"].map { |fragment| fragment["id"] }).must_equal %w[a-2]

      [before, after_grant, after_revoke].each do |doc|
        _(doc["next_cursor"]).must_equal "cursor-3"
      end
    end
  end

  describe "fallback and hidden-item handling" do
    it "hides an item instead of aborting when its check raises and a fallback is configured" do
      registry = Object.new
      def registry.approve?(app_id, id)
        raise RaisingRegistry::AccessDenied, id if id == "a-2"

        true
      end

      representer = Module.new do
        include Representable::Hash

        property :app_id, as: :app
        property :cursor
        property :next_cursor

        collection :associations,
                   getter: ->(options) { represented.associations },
                   extend: Module.new {
                     include Representable::Hash
                     property :id
                     property :label
                   },
                   skip_render: ->(options) {
                     input, user_options = options[:input], options[:user_options]
                     begin
                       !user_options[:access].approve?(input.app_id, input.id)
                     rescue RaisingRegistry::AccessDenied
                       true
                     end
                   }
      end

      doc = page_one.extend(representer).to_hash(user_options: {access: registry})

      _(doc["associations"].map { |fragment| fragment["id"] }).must_equal %w[a-1 a-3]
      _(doc["next_cursor"]).must_equal "cursor-3"
      _(AssociationGetter.calls).must_equal [["app-1", "cursor-0", %w[a-1 a-2 a-3]]]
    end

    it "lets an unrescued check failure surface while the window getter already ran" do
      registry = Object.new
      def registry.approve?(_app_id, _id)
        raise RaisingRegistry::AccessDenied, "boom"
      end

      representer = Module.new do
        include Representable::Hash

        collection :associations,
                   getter: ->(options) { represented.associations },
                   extend: Module.new {
                     include Representable::Hash
                     property :id
                   },
                   skip_render: ->(options) {
                     input, user_options = options[:input], options[:user_options]
                     !user_options[:access].approve?(input.app_id, input.id)
                   }
      end

      assert_raises(RaisingRegistry::AccessDenied) do
        page_one.extend(representer).to_hash(user_options: {access: registry})
      end
      _(AssociationGetter.calls).must_equal [["app-1", "cursor-0", %w[a-1 a-2 a-3]]]
    end
  end
end
