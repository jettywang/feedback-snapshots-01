# frozen_string_literal: true
require_relative "spec_helper"

describe "optimistic_locking plugin lock generations" do
  before do
    @db = Sequel.mock(:numrows=>1, :fetch=>{:id=>1, :name=>'John', :lock_version=>2, :lock_generation=>'gen-a'})
    @c = Class.new(Sequel::Model(@db[:people])) do
      plugin :optimistic_locking, :lock_column=>:lock_version, :lock_generation_column=>:lock_generation
    end
    @c.columns :id, :name, :lock_version, :lock_generation
    @db.sqls
  end

  it "should use the lock generation in the instance filter on update" do
    @c[1].update(:name=>'Jim')
    @db.sqls.must_include "UPDATE people SET name = 'Jim', lock_version = 3 WHERE ((id = 1) AND (lock_version = 2) AND (lock_generation = 'gen-a'))"
  end

  it "should use the lock generation in the instance filter on destroy" do
    @c[1].destroy
    @db.sqls.must_include "DELETE FROM people WHERE ((id = 1) AND (lock_version = 2) AND (lock_generation = 'gen-a'))"
  end

  it "should not use a generation filter if no generation column is configured" do
    c = Class.new(Sequel::Model(@db[:people])) do
      plugin :optimistic_locking
    end
    c.columns :id, :name, :lock_version, :lock_generation
    c[1].update(:name=>'Jim')
    @db.sqls.must_include "UPDATE people SET name = 'Jim', lock_version = 3 WHERE ((id = 1) AND (lock_version = 2))"
  end

  it "should raise an error for an object with no generation" do
    @db.fetch = {:id=>1, :name=>'John', :lock_version=>2, :lock_generation=>nil}
    proc{@c[1].update(:name=>'Jim')}.must_raise(Sequel::NoExistingObject)
  end

  it "should assign a generation to new records" do
    @c.new(:name=>'Jim').save
    @db.sqls.grep(/INSERT/).first.must_match(/lock_generation/)
  end

  it "should not assign a generation to new records if :assign_lock_generation is false" do
    c = Class.new(Sequel::Model(@db[:people])) do
      plugin :optimistic_locking, :lock_column=>:lock_version, :lock_generation_column=>:lock_generation, :assign_lock_generation=>false
    end
    c.columns :id, :name, :lock_version, :lock_generation
    c.new(:name=>'Jim').save
    @db.sqls.grep(/INSERT/).first.wont_match(/lock_generation/)
  end

  it "should allow regenerating the object's generation" do
    p = @c[1]
    p.regenerate_lock_generation!
    p.lock_generation.wont_equal 'gen-a'
  end

  it "should regenerate the generation of all rows in a dataset" do
    @c.regenerate_lock_generation
    sql = @db.sqls.grep(/UPDATE/).last
    sql.must_match(/\AUPDATE people SET lock_generation = '/)
  end

  it "should add a new generation to rows when using dataset_with_new_lock_generation" do
    ds = @c.dataset_with_new_lock_generation
    ds.opts[:select].last.must_be_kind_of Sequel::SQL::AliasedExpression
  end

  it "should exclude the existing generation column in dataset_with_new_lock_generation" do
    sql = @c.dataset_with_new_lock_generation.select_sql
    sql.wont_match(/SELECT \*/)
    sql.must_match(/id, name, lock_version, CAST/)
    sql.must_match(/AS lock_generation FROM/)
  end

  it "should use the generation written by an update as the filter for the next update" do
    p = @c[1]
    p.update(:name=>'Jim')
    @c.dataset = @c.dataset.with_fetch(:id=>1, :name=>'John', :lock_version=>3, :lock_generation=>'gen-a')
    p.update(:name=>'Bob')
    @db.sqls.grep(/UPDATE/).last.must_equal "UPDATE people SET name = 'Bob', lock_version = 4 WHERE ((id = 1) AND (lock_version = 3) AND (lock_generation = 'gen-a'))"
  end
end
