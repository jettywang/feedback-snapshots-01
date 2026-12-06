require "test_helper"
require "shrine/plugins/metadata_attributes"

describe Shrine::Plugins::MetadataAttributes do
  before do
    @attacher = attacher { plugin :metadata_attributes }
    @shrine   = @attacher.shrine_class

    @entity = entity(file_data: nil)

    @attacher.load_entity(@entity, :file)
  end

  describe "Attacher" do
    describe "#column_values" do
      it "returns metadata attributes" do
        @attacher.class.metadata_attributes size: :size, mime_type: :type
        @entity.class.attr_reader :file_size, :file_type

        @attacher.attach fakeio("file", content_type: "text/plain")

        assert_equal Hash[
          file_data: @attacher.file.to_json,
          file_size: 4,
          file_type: "text/plain",
        ], @attacher.column_values
      end

      it "allows specifying full record attribute name" do
        @attacher.class.metadata_attributes filename: "original_filename"
        @entity.class.attr_reader :original_filename

        @attacher.attach fakeio("file", filename: "nature.jpg")

        assert_equal Hash[
          file_data:         @attacher.file.to_json,
          original_filename: "nature.jpg",
        ], @attacher.column_values
      end

      it "skips attributes that are not defined" do
        @attacher.class.metadata_attributes size: :size, mime_type: :type

        @attacher.attach fakeio("file", content_type: "text/plain")

        assert_equal Hash[
          file_data: @attacher.file.to_json,
        ], @attacher.column_values
      end

      it "works with metadata attributes defined when loading the plugin" do
        @shrine.plugin :metadata_attributes, size: :size, mime_type: :type
        @entity.class.attr_reader :file_size, :file_type

        @attacher.attach fakeio("file", content_type: "text/plain")

        assert_equal Hash[
          file_data: @attacher.file.to_json,
          file_size: @attacher.file.size,
          file_type: @attacher.file.mime_type,
        ], @attacher.column_values
      end

      it "returns nil values without attachment" do
        @shrine.plugin :metadata_attributes, size: :size, mime_type: :type
        @entity.class.attr_reader :file_size, :file_type

        assert_equal Hash[
          file_data: nil,
          file_size: nil,
          file_type: nil,
        ], @attacher.column_values
      end
    end

    describe "explicit source mapping" do
      it "reads the value from the declared metadata source" do
        @attacher.class.metadata_attributes(
          display_name: { source: :filename, provenance: :user }
        )
        @entity.class.attr_reader :file_display_name

        @attacher.attach fakeio("file", filename: "nature.jpg")

        assert_equal Hash[
          file_data:        @attacher.file.to_json,
          file_display_name: "nature.jpg",
        ], @attacher.column_values
      end

      it "accepts a full record column name with an explicit source" do
        @attacher.class.metadata_attributes(
          "original_filename" => { source: :filename, provenance: :user }
        )
        @entity.class.attr_reader :original_filename

        @attacher.attach fakeio("file", filename: "nature.jpg")

        assert_equal "nature.jpg", @attacher.column_values[:original_filename]
      end

      it "does not let a later merge change the source of an existing mapping" do
        @attacher.class.metadata_attributes(
          display_name: { source: :filename, provenance: :user }
        )

        assert_raises(Shrine::Error) do
          @attacher.class.metadata_attributes(
            display_name: { source: :mime_type, provenance: :uploader }
          )
        end

        mapping = @attacher.class.metadata_attributes[:display_name]
        assert_equal "filename", mapping.source
      end

      it "is idempotent when the same declaration is registered again" do
        declaration = { display_name: { source: :filename, provenance: :user } }

        @attacher.class.metadata_attributes(declaration)
        @attacher.class.metadata_attributes(declaration)

        assert_equal 1, @attacher.class.metadata_attributes.size
      end

      it "rejects declarations that resolve to the same record column" do
        @attacher.class.metadata_attributes(
          display_name: { source: :filename, provenance: :user }
        )
        @attacher.class.metadata_attributes(
          "file_display_name" => { source: :mime_type, provenance: :uploader }
        )

        @entity.class.attr_reader :file_display_name

        assert_raises(Shrine::Error) { @attacher.column_values }
      end
    end

    describe "provenance" do
      it "records the declared provenance for the mapped source" do
        @attacher.class.metadata_attributes(
          display_name: { source: :filename, provenance: :user }
        )

        @attacher.attach fakeio("file", filename: "nature.jpg")

        assert_equal :user, @attacher.attribute_provenance(:file_display_name)
        assert @attacher.attribute_source_known?(:file_display_name)
      end

      it "reports :unknown for a legacy attachment without provenance data" do
        @attacher.class.metadata_attributes(
          display_name: { source: :filename, provenance: :user }
        )
        @entity.class.attr_reader :file_display_name

        # Hand-built column JSON in the shape persisted before provenance
        # tracking existed: it has no provenance key at all.
        legacy_data = JSON.generate(
          "id" => "legacy/old.jpg",
          "storage" => "store",
          "metadata" => {
            "filename" => "old.jpg",
            "size" => 12,
            "mime_type" => "image/jpeg",
          }
        )
        refute legacy_data.include?("shrine_attribute_provenance")

        @attacher.load_column(legacy_data)

        assert_equal "old.jpg", @attacher.file.original_filename
        assert_equal :unknown, @attacher.attribute_provenance(:file_display_name)
        refute @attacher.attribute_source_known?(:file_display_name)
        assert_equal "old.jpg", @attacher.column_values[:file_display_name]
      end

      it "returns nil provenance for an undeclared column" do
        assert_nil @attacher.attribute_provenance(:file_display_name)
      end

      it "does not add provenance data for shorthand mappings" do
        @attacher.class.metadata_attributes size: :size, mime_type: :type

        @attacher.attach fakeio("file", content_type: "text/plain")

        refute @attacher.file.metadata.key?(
          Shrine::Plugins::MetadataAttributes::PROVENANCE_KEY
        )
      end

      it "records provenance through assign and change as well as attach" do
        @attacher.class.metadata_attributes(
          display_name: { source: :filename, provenance: :user }
        )

        @attacher.assign(fakeio("file", filename: "assigned.jpg"))
        assert_equal :user, @attacher.attribute_provenance(:file_display_name)

        replacement = @shrine.upload(
          fakeio("file", filename: "changed.jpg"), :store
        )
        @attacher.change(replacement)
        assert_equal :user, @attacher.attribute_provenance(:file_display_name)
        assert_equal "changed.jpg", replacement.metadata["filename"]
      end
    end

    describe "serialization round trip" do
      it "keeps the authorized external name across column mapping and JSON" do
        @attacher.class.metadata_attributes(
          display_name: { source: :filename, provenance: :user }
        )
        @entity.class.attr_reader :file_display_name

        # The user-provided name and the name extracted from the original file
        # are identical at registration time.
        @attacher.attach(fakeio("report", filename: "quarterly.pdf"))
        serialized = @attacher.column_data

        reloaded = @shrine::Attacher.new
        reloaded.load_entity(@entity, :file)
        reloaded.class.metadata_attributes(
          display_name: { source: :filename, provenance: :user }
        )
        reloaded.load_column(serialized)

        assert_equal "quarterly.pdf", reloaded.column_values[:file_display_name]
        assert_equal :user, reloaded.attribute_provenance(:file_display_name)
      end
    end
  end

  it "integrates with model plugin" do
    @shrine.plugin :model
    @attacher.class.metadata_attributes size: :size, mime_type: :type

    model_class = model_class(:file_data, :file_size, :file_type)
    model       = model_class.new

    @attacher.load_model(model, :file)
    @attacher.attach(fakeio("file", content_type: "text/plain"))

    assert_equal @attacher.file.to_json, model.file_data
    assert_equal 4,                      model.file_size
    assert_equal "text/plain",           model.file_type
  end

  it "merges mappings when loading the plugin" do
    @shrine.plugin :metadata_attributes, size: :size
    @shrine.plugin :metadata_attributes, mime_type: :type
    @entity.class.attr_reader :file_size, :file_type

    @attacher.attach fakeio("file", content_type: "text/plain")

    assert_equal Hash[
      file_data: @attacher.file.to_json,
      file_size: 4,
      file_type: "text/plain",
    ], @attacher.column_values
  end

  it "does not let internal metadata changes replace the authorized external name" do
    @shrine.plugin :model
    @attacher.class.metadata_attributes(
      display_name: { source: :filename, provenance: :user }
    )

    model_class = model_class(:file_data, :file_display_name)
    model       = model_class.new
    @attacher.load_model(model, :file)

    # Registration: user name and extracted filename start out identical.
    @attacher.attach(fakeio("report", filename: "quarterly.pdf"))
    assert_equal "quarterly.pdf", model.file_display_name
    assert_equal :user, @attacher.attribute_provenance(:file_display_name)

    # The internal metadata column may change on the next assignment...
    @attacher.file.metadata["filename"] = "internally-renamed.pdf"
    @attacher.set(@attacher.file)

    # ...the synced value follows the internal column, but the authorized
    # external name keeps its original provenance: it is not silently
    # re-authorized by the new internal value.
    assert_equal "internally-renamed.pdf", model.file_display_name
    assert_equal :user, @attacher.attribute_provenance(:file_display_name)

    # Provenance survives serialization and is still :user after reload.
    reloaded = @shrine::Attacher.from_entity(@entity, :file)
    reloaded.class.metadata_attributes(
      display_name: { source: :filename, provenance: :user }
    )
    reloaded.load_column(@attacher.column_data)
    assert_equal :user, reloaded.attribute_provenance(:file_display_name)
    assert reloaded.attribute_source_known?(:file_display_name)
  end
end
