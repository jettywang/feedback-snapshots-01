# frozen_string_literal: true
require_relative "spec_helper"

Sequel.extension :sqlite_collation

describe "sqlite_collation extension" do
  before do
    @db = Sequel.mock(:host=>'sqlite')
    @db.extension :sqlite_collation
  end

  it "should only be supported on SQLite databases" do
    proc do
      Sequel.mock(:host=>'postgres').extension(:sqlite_collation)
    end.must_raise Sequel::Error
  end

  it "should support reindexing all indexes, a table, or a collation" do
    @db.reindex.must_be_nil
    @db.reindex(table: :items).must_be_nil
    @db.reindex(collation: :lingua).must_be_nil
    @db.sqls.must_equal ["REINDEX", "REINDEX `items`", "REINDEX `lingua`"]
  end

  it "should resolve an index reindex through the owning table" do
    @db.fetch = [{:tbl_name=>"items"}]
    @db.reindex(index: :items_name_index).must_be_nil
    @db.sqls.must_include "REINDEX `items`"
  end

  it "should raise when reindexing a nonexistent index" do
    @db.fetch = []
    proc do
      @db.reindex(index: :missing)
    end.must_raise Sequel::Error
  end

  it "should not allow conflicting reindex options" do
    proc do
      @db.reindex(table: :items, index: :items_name_index)
    end.must_raise Sequel::Error
    proc do
      @db.reindex(table: :items, collation: :lingua)
    end.must_raise Sequel::Error
  end

  it "should require a comparator when registering a collation" do
    proc do
      @db.register_collation(:lingua)
    end.must_raise Sequel::Error
  end

  it "should accept a block comparator and wrap callable objects" do
    @db.register_collation(:block) { |a, b| a <=> b }
    comparator = @db.instance_variable_get(:@collation_registry)["block"]
    comparator.must_respond_to :compare
    comparator.compare("a", "b").must_equal(-1)

    @db.register_collation(:proc, proc { |a, b| a <=> b })
    @db.instance_variable_get(:@collation_registry)["proc"].must_respond_to :compare
  end

  it "should report an empty mock schema as consistent" do
    @db.indexes_consistent?.must_equal true
  end
end

describe "sqlite_collation extension on a real SQLite database" do
  before do
    @path = File.join(Dir.tmpdir, "sequel_sqlite_collation_spec_#$$.db")
    File.delete(@path) if File.exist?(@path)
    @db = Sequel.sqlite(@path)
    @db.extension :sqlite_collation
    @db.register_collation(:lingua) { |a, b| a <=> b }
    @db.create_table(:items) do
      primary_key :id
      String :name, null: false, collate: :lingua
      index :name, unique: true
    end
    @db[:items].multi_insert([{:name=>"Apple"}, {:name=>"banana"}, {:name=>"Cherry"}])
  end

  after do
    @db.disconnect
    File.delete(@path) if File.exist?(@path)
  end

  it "should keep registered collations available on connections opened later" do
    @db.disconnect
    @db[:items].order(:name).map(:name).must_equal ["Apple", "Cherry", "banana"]
  end

  it "should report indexes consistent while the collation is registered" do
    @db.indexes_consistent?.must_equal true
    @db.assert_indexes_consistent!
  end

  it "should cache the cheap consistency check until collations change" do
    @db.indexes_consistent?.must_equal true
    @db.instance_variable_get(:@collation_index_consistency).wont_be_nil
    @db.register_collation(:other) { |a, b| a <=> b }
    @db.instance_variable_get(:@collation_index_consistency).must_be_nil
  end

  it "should detect an index collation that was never registered" do
    ghost = File.join(Dir.tmpdir, "sequel_sqlite_collation_ghost_#$$.db")
    File.delete(ghost) if File.exist?(ghost)
    raw = SQLite3::Database.new(ghost)
    comparator = Class.new do
      def compare(a, b)
        a <=> b
      end
    end.new
    raw.collation("ghost", comparator)
    raw.execute("CREATE TABLE ghosts(name TEXT COLLATE ghost)")
    raw.execute("CREATE INDEX ghosts_name_index ON ghosts(name COLLATE ghost)")
    raw.close

    db = Sequel.sqlite(ghost)
    db.extension :sqlite_collation
    db.indexes_consistent?.must_equal false
    proc do
      db.assert_indexes_consistent!
    end.must_raise Sequel::SQLite::Collation::InconsistentIndexError

    db.register_collation(:ghost) { |a, b| a <=> b }
    db.indexes_consistent?.must_equal true
    db.disconnect
  ensure
    File.delete(ghost) if File.exist?(ghost)
  end

  it "should detect changed comparison rules with the full check" do
    @db.disconnect
    db = Sequel.sqlite(@path)
    db.extension :sqlite_collation
    db.register_collation(:lingua) { |a, b| a.downcase <=> b.downcase }
    db.indexes_consistent?.must_equal true
    db.indexes_consistent?(full: true).must_equal false
    proc do
      db.assert_indexes_consistent!(full: true)
    end.must_raise Sequel::SQLite::Collation::InconsistentIndexError
    db.disconnect
  end

  it "should rebuild indexes so ordering and uniqueness share the collation rule" do
    @db.disconnect
    db = Sequel.sqlite(@path)
    db.extension :sqlite_collation
    db.register_collation(:lingua) { |a, b| a.downcase <=> b.downcase }
    db.indexes_consistent?(full: true).must_equal false

    db.reindex_for_collation_change!
    db.indexes_consistent?(full: true).must_equal true
    db[:items].order(:name).map(:name).must_equal ["Apple", "banana", "Cherry"]

    proc do
      db[:items].insert(:name=>"apple")
    end.must_raise Sequel::UniqueConstraintViolation
    db[:items].insert(:name=>"date")
    db[:items].count.must_equal 4
    db.disconnect
  end

  it "should support a full integrity verification during recovery" do
    @db.disconnect
    db = Sequel.sqlite(@path)
    db.extension :sqlite_collation
    db.register_collation(:lingua) { |a, b| a.downcase <=> b.downcase }
    db.reindex_for_collation_change!(full: true)
    db.indexes_consistent?(full: true).must_equal true
    db.disconnect
  end

  it "should support reindexing a table, an index, and a collation" do
    @db.reindex(table: :items).must_be_nil
    @db.reindex(index: :items_name_index).must_be_nil
    @db.reindex(collation: :lingua).must_be_nil
  end

  it "should check a single table while refusing views" do
    @db.indexes_consistent?(table: :items).must_equal true
    @db.run("CREATE VIEW items_view AS SELECT id, name FROM items")
    proc do
      @db.indexes_consistent?(table: :items_view)
    end.must_raise Sequel::Error
  end

  it "should warm and freeze the consistency cache when the database is frozen" do
    @db.freeze
    @db.indexes_consistent?.must_equal true
    proc do
      @db.register_collation(:z) { |a, b| a <=> b }
    end.must_raise FrozenError
  end
end if defined?(SQLite3::Database)
