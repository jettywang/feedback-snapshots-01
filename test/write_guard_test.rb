require "test_helper"

class WriteGuardTest < Minitest::Spec
  Song = Struct.new(:id, :title, :genre)

  # A stateful policy: the first +allow+ writes are granted, everything after is denied.
  # Because the same guard flows into nested representers, it demonstrates a decision
  # changing while one request is still being parsed.
  class CountdownPolicy
    def initialize(allow)
      @remaining = allow
    end

    def call(_context)
      @remaining -= 1
      @remaining >= 0
    end
  end

  describe "granted existing object" do
    representer! do
      nested = Module.new do
        include Representable::Hash
        property :title
      end

      property :song, instance: ->(options) { options[:represented].song }, extend: nested do
        property :title
      end
    end

    it "writes into the existing instance and records target, input and binding" do
      existing = Song.new(3, "Original", "pop")
      album    = OpenStruct.new(song: existing).extend(representer)
      guard    = Representable::Guard.new(->(_ctx) { true })

      album.from_hash({"song" => {"title" => "Updated"}}, user_options: {write_guard: guard})

      _(existing.title).must_equal "Updated"        # existing object mutated in place
      _(existing.genre).must_equal "pop"            # untouched field survives

      top = guard.attempts.find { |a| a.property == :song }
      _(top.target).must_equal existing               # final target instance
      _(top.input).must_equal({"title" => "Updated"}) # source fragment from the document
      _(top.binding.name).must_equal "song"
      _(top.allowed?).must_equal true
      _(guard.denied).must_equal []
    end
  end

  describe "granted new object" do
    representer! do
      property :title
      property :genre

      property :song, class: Song do
        property :id
        property :title
      end
    end

    let(:document) do
      {"title" => "Roxanne", "genre" => "rock", "song" => {"id" => 7, "title" => "So Lonely"}}
    end

    it "builds and populates the new instance" do
      album = OpenStruct.new.extend(representer)
      guard = Representable::Guard.new(->(_ctx) { true })

      album.from_hash(document, user_options: {write_guard: guard})

      _(album.song).must_equal Song.new(7, "So Lonely", nil)
      _(album.title).must_equal "Roxanne"
      _(album.genre).must_equal "rock"
      _(guard.denied).must_equal []

      top = guard.attempts.group_by(&:property)
      _(top.keys.sort).must_equal [:genre, :id, :song, :title]
      _(top[:song].first.target).must_equal album.song # the freshly built instance
      _(top[:song].first.input).must_equal({"id" => 7, "title" => "So Lonely"})
    end
  end

  describe "partial processing (allow_partial: true)" do
    representer! do
      property :title
      property :genre

      property :song, class: Song do
        property :id
        property :title
      end
    end

    let(:document) do
      {"title" => "Roxanne", "genre" => "rock", "song" => {"id" => 7, "title" => "So Lonely"}}
    end

    it "skips a denied scalar, writes the rest and keeps every decision reviewable" do
      album = OpenStruct.new.extend(representer)
      guard = Representable::Guard.new(->(ctx) { ctx[:property] != :genre }, allow_partial: true)

      album.from_hash(document, user_options: {write_guard: guard})

      _(album.title).must_equal "Roxanne"             # written
      _(album.song).must_equal Song.new(7, "So Lonely", nil) # nested write happened
      _(album.genre).must_be_nil                      # denied scalar never written

      denied = guard.denied.select { |a| a.property == :genre }
      _(denied.size).must_equal 1
      _(denied.first.input).must_equal "rock"
      _(denied.first.target).must_equal album         # instance that would receive the value
    end

    it "denies a nested typed object before it is deserialized or assigned" do
      guard = Representable::Guard.new(->(ctx) { ctx[:property] != :song }, allow_partial: true)
      album = OpenStruct.new.extend(representer)

      album.from_hash(document, user_options: {write_guard: guard})

      _(album.song).must_be_nil                       # nested object never assigned
      _(album.title).must_equal "Roxanne"
      denied = guard.denied.find { |a| a.property == :song }
      _(denied.input).must_equal({"id" => 7, "title" => "So Lonely"})
    end
  end

  describe "strict mode (allow_partial: false, the default)" do
    representer! do
      property :title
      property :genre
    end

    it "raises on the first denial and keeps the recorded state" do
      album = OpenStruct.new.extend(representer)
      guard = Representable::Guard.new(->(ctx) { ctx[:property] != :genre })

      error = assert_raises(Representable::Guard::Denied) do
        album.from_hash({"title" => "Roxanne", "genre" => "rock"}, user_options: {write_guard: guard})
      end

      _(album.title).must_equal "Roxanne"             # processed before the denial
      _(album.genre).must_be_nil                      # denied property not written
      _(error.attempt.property).must_equal :genre
      _(guard.attempts.last.property).must_equal :genre # state retained for inspection
      _(guard.denied.size).must_equal 1
    end
  end

  describe "policy that changes mid-request" do
    representer! do
      property :title
      property :genre
    end

    it "re-evaluates the policy for every property and records each decision" do
      album = OpenStruct.new.extend(representer)
      guard = Representable::Guard.new(CountdownPolicy.new(1), allow_partial: true)

      album.from_hash({"title" => "Roxanne", "genre" => "rock"}, user_options: {write_guard: guard})

      _(album.title).must_equal "Roxanne"             # first review allowed
      _(album.genre).must_be_nil                      # second review denied
      _(guard.attempts.map(&:allowed?)).must_equal [true, false]
      _(guard.denied.map(&:property)).must_equal [:genre]
    end
  end

  describe "collection items" do
    representer! do
      collection :songs, class: Song do
        property :id
        property :title
      end
    end

    it "authorizes each item and drops only the denied one" do
      album = OpenStruct.new(songs: []).extend(representer)
      guard = Representable::Guard.new(->(ctx) { !ctx[:input].is_a?(Hash) || ctx[:input]["id"] != 2 }, allow_partial: true)

      album.from_hash(
        {"songs" => [{"id" => 1, "title" => "A"}, {"id" => 2, "title" => "B"}]},
        user_options: {write_guard: guard}
      )

      _(album.songs).must_equal [Song.new(1, "A", nil)]
      item_attempts = guard.attempts.select { |a| a.property == :songs }
      _(item_attempts.map(&:index)).must_equal [0, 1]
      _(item_attempts.map { |a| a.input["id"] }).must_equal [1, 2]
      _(item_attempts.map(&:allowed?)).must_equal [true, false]
      _(guard.denied.first.target.class).must_equal Song # built, but never attached
      _(album.songs.map(&:id)).wont_include 2
    end
  end

  describe "custom populator still works" do
    representer! do
      property :song, populator: ->(_input, options) {
        options[:represented].song = Song.new(99, "Populated", nil)
      }, class: Song do
        property :title
      end
    end

    it "runs the populator and then reviews the populated target" do
      album = OpenStruct.new.extend(representer)
      seen  = []
      guard = Representable::Guard.new(->(ctx) { seen << ctx[:target] if ctx[:property] == :song; true })

      album.from_hash({"song" => {"title" => "Whatever"}}, user_options: {write_guard: guard})

      _(album.song.id).must_equal 99                  # populator created the object
      top = guard.attempts.find { |a| a.property == :song }
      _(top.target).must_equal album.song             # guard reviewed the populator's target
      _(seen).must_equal [album.song]
    end

    it "can still veto a populator-provided object" do
      album = OpenStruct.new.extend(representer)
      guard = Representable::Guard.new(->(_ctx) { false }, allow_partial: true)

      album.from_hash({"song" => {"title" => "X"}}, user_options: {write_guard: guard})

      _(guard.denied.find { |a| a.property == :song }).wont_be_nil
    end
  end

  describe "without a guard" do
    representer! do
      property :title
      property :genre
    end

    it "behaves exactly as before" do
      album = OpenStruct.new.extend(representer)
      album.from_hash({"title" => "Roxanne", "genre" => "rock"})

      _(album.title).must_equal "Roxanne"
      _(album.genre).must_equal "rock"
    end
  end
end
