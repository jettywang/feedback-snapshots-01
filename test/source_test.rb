require "test_helper"
require "representable/json"

# A cooperation document where the default carries a public description, while the
# same-named field from actual business input is only read for approved sources.
class SourceTest < Minitest::Spec
  Song = Struct.new(:title, :note)

  let(:representer) do
    Module.new do
      include Representable::JSON

      property :title
      property :note, default: "not public", sources: [:internal]
    end
  end

  describe "missing fragment" do
    let(:song) { Song.new.extend(representer).from_hash({}, source: :public) }

    it "applies the public default" do
      _(song.note).must_equal "not public"
    end

    it "renders the public description as Hash" do
      _(song.to_hash).must_equal({"note" => "not public"})
    end
  end

  describe "actual value from approved source" do
    let(:song) { Song.new.extend(representer).from_hash({"note" => "secret"}, source: :internal) }

    it "writes the controlled value" do
      _(song.note).must_equal "secret"
    end

    it "renders the internal value as JSON" do
      _(song.to_json).must_equal %({"note":"secret"})
    end
  end

  describe "actual value from unapproved source" do
    let(:song) { Song.new.extend(representer).from_hash({"note" => "secret"}, source: :public) }

    it "never writes the unapproved value" do
      _(song.note).must_be_nil
    end

    it "still renders the public default" do
      _(song.to_hash).must_equal({"note" => "not public"})
    end
  end

  describe "without :source" do
    it "rejects present fragments" do
      song = Song.new.extend(representer).from_hash({"note" => "secret"})

      _(song.note).must_be_nil
    end
  end

  describe "properties without :sources" do
    it "keep their existing behavior" do
      song = Song.new.extend(representer).from_hash({"title" => "Roxanne"}, source: :public)

      _(song.title).must_equal "Roxanne"
    end
  end

  describe "nested representer" do
    Album = Struct.new(:name, :song)

    let(:album_representer) do
      song_representer = representer

      Module.new do
        include Representable::Hash

        property :name
        property :song, extend: song_representer, class: Song
      end
    end

    it "does not let unapproved sources become the public default" do
      album = Album.new.extend(album_representer).from_hash({"song" => {"note" => "secret"}}, source: :public)

      _(album.song.note).must_be_nil
      _(album.song.to_hash).must_equal({"note" => "not public"})
    end

    it "reads controlled values when the source is approved" do
      album = Album.new.extend(album_representer).from_hash({"song" => {"note" => "secret"}}, source: :internal)

      _(album.song.note).must_equal "secret"
    end
  end

  describe "aliased property" do
    let(:aliased_representer) do
      Module.new do
        include Representable::Hash

        property :note, as: :internalNote, default: "not public", sources: [:internal]
      end
    end

    it "does not let the alias turn unapproved input into the public default" do
      song = Song.new.extend(aliased_representer).from_hash({"internalNote" => "secret"}, source: :public)

      _(song.note).must_be_nil
      _(song.to_hash).must_equal({"internalNote" => "not public"})
    end

    it "reads the aliased field for approved sources" do
      song = Song.new.extend(aliased_representer).from_hash({"internalNote" => "secret"}, source: :internal)

      _(song.note).must_equal "secret"
    end
  end

  describe "dynamic :sources" do
    let(:dynamic_representer) do
      Module.new do
        include Representable::Hash

        property :note, default: "not public", sources: ->(options) { options[:user_options][:sources] }
      end
    end

    it "authorizes per call" do
      song = Song.new.extend(dynamic_representer).from_hash({"note" => "secret"}, source: :internal, user_options: {sources: [:internal]})

      _(song.note).must_equal "secret"
    end

    it "rejects per call" do
      song = Song.new.extend(dynamic_representer).from_hash({"note" => "secret"}, source: :internal, user_options: {sources: []})

      _(song.note).must_be_nil
    end
  end
end
