# frozen_string_literal: true
require_relative "spec_helper"

describe "sharding plugin with optimistic_locking lock generations" do
  before do
    @db = Sequel.mock(:numrows=>1, :fetch=>{:id=>1, :payload=>'x', :lock_version=>0, :lock_generation=>'gen-a'},
      :servers=>{:s1=>{}, :s2=>{}})
    @c = Class.new(Sequel::Model(@db[:items])) do
      plugin :sharding
      plugin :optimistic_locking, :lock_column=>:lock_version, :lock_generation_column=>:lock_generation
    end
    @c.columns :id, :payload, :lock_version, :lock_generation
    @db.sqls
  end

  it "should include the generation filter in an update on the object's shard" do
    @c.server(:s1).first.update(:payload=>'y')
    @db.sqls.must_include "UPDATE items SET payload = 'y', lock_version = 1 WHERE ((id = 1) AND (lock_version = 0) AND (lock_generation = 'gen-a')) -- s1"
  end

  it "should include the generation filter in a destroy on the object's shard" do
    @c.server(:s1).first.destroy
    @db.sqls.must_include "DELETE FROM items WHERE ((id = 1) AND (lock_version = 0) AND (lock_generation = 'gen-a')) -- s1"
  end

end
