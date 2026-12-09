# frozen_string_literal: true
require_relative "../adapters/spec_helper"

describe "optimistic_locking plugin lock generations" do
  before do
    @db = DB
    @db.create_table!(:lock_gen_items) do
      primary_key :id
      String :payload
      Integer :lock_version, :default=>0, :null=>false
      String :lock_generation
      index :lock_generation
    end
    @m = Class.new(Sequel::Model(@db[:lock_gen_items])) do
      plugin :optimistic_locking, :lock_column=>:lock_version, :lock_generation_column=>:lock_generation
    end
  end

  after do
    @db.drop_table?(:lock_gen_items)
  end

  it "should assign a generation on create and allow updates" do
    obj = @m.create(:payload=>'a')
    obj.lock_generation.wont_be_nil
    obj.update(:payload=>'b')
    @db[:lock_gen_items].get(:payload).must_equal 'b'
    @db[:lock_gen_items].get(:lock_version).must_equal 1
  end

  it "should reject a write-back whose generation changed even if the version matches" do
    @db[:lock_gen_items].insert(:id=>1, :payload=>'old', :lock_version=>0, :lock_generation=>'gen-old')
    obj = @m[1]
    @db[:lock_gen_items].where(:id=>1).update(:lock_generation=>'gen-new')
    proc{obj.update(:payload=>'stale')}.must_raise(Sequel::NoExistingObject)
    @db[:lock_gen_items].get(:payload).must_equal 'old'
  end

  it "should reject a bare same-number row copied from an independent database" do
    @db[:lock_gen_items].insert(:id=>1, :payload=>'current', :lock_version=>5, :lock_generation=>'gen-current')
    copy = @m.load(:id=>1, :payload=>'copied', :lock_version=>5, :lock_generation=>'gen-copy')
    proc{copy.update(:payload=>'overwrite')}.must_raise(Sequel::NoExistingObject)
    @db[:lock_gen_items].get(:payload).must_equal 'current'
  end

  it "should fail closed for a row with no generation" do
    @db[:lock_gen_items].insert(:id=>1, :payload=>'x', :lock_version=>0, :lock_generation=>nil)
    proc{@m[1].update(:payload=>'y')}.must_raise(Sequel::NoExistingObject)
    @db[:lock_gen_items].get(:payload).must_equal 'x'
  end

  it "should copy rows with a new generation and the same version" do
    @db[:lock_gen_items].insert(:id=>1, :payload=>'src', :lock_version=>3, :lock_generation=>'src-gen')
    rows = @m.dataset_with_new_lock_generation(@db[:lock_gen_items]).all
    rows.first[:lock_version].must_equal 3
    rows.first[:lock_generation].wont_equal 'src-gen'
  end

  it "should regenerate generations for a dataset" do
    @db[:lock_gen_items].insert(:id=>1, :payload=>'src', :lock_version=>0, :lock_generation=>'src-gen')
    @m.regenerate_lock_generation(@db[:lock_gen_items])
    @db[:lock_gen_items].get(:lock_generation).wont_equal 'src-gen'
  end
end
