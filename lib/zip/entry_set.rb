# frozen_string_literal: true

module Zip
  class EntrySet # :nodoc:all
    include Enumerable

    attr_reader :entry_set
    protected   :entry_set

    def initialize(an_enumerable = [])
      super()
      @entry_set = {}
      # Physical insertion (central-directory write) order. The name index
      # above groups same-name records into buckets, so its hash value order
      # regroups interleaved duplicates and is not the order a checker that
      # walks the directory record by record relies on. Keep the sequence of
      # Entry objects separately and make #entries/#each follow it.
      @ordered_entries = []
      an_enumerable.each { |o| push(o) }
    end

    def include?(entry)
      @entry_set.include?(to_key(entry))
    end

    # Returns the single entry matching `entry` (or `nil` if there isn't
    # one) when `Zip.allow_duplicate_entry_names` is off. When it's on,
    # returns an Array of every entry matching `entry` (empty if there are
    # none).
    def find_entry(entry)
      bucket = @entry_set[to_key(entry)]
      return bucket&.first unless ::Zip.allow_duplicate_entry_names

      # Return a copy, not the live bucket, so callers iterating the result
      # (e.g. to delete entries one by one) aren't mutating storage they're
      # currently iterating over.
      bucket ? bucket.dup : []
    end

    def <<(entry)
      return unless entry

      key = to_key(entry)
      bucket = @entry_set[key]

      if ::Zip.allow_duplicate_entry_names
        (bucket ||= []) << entry
        @entry_set[key] = bucket
        @ordered_entries << entry
      else
        # Off, the new record replaces whatever was stored under this key.
        # Remove the replaced object from the physical sequence by identity
        # (Entry#== is content-based, so Array#delete could remove a
        # different, attribute-identical duplicate).
        if bucket
          replaced = bucket.first
          @ordered_entries.delete_if { |candidate| candidate.equal?(replaced) }
        end
        @entry_set[key] = [entry]
        @ordered_entries << entry
      end

      @entry_set[key]
    end

    alias push <<

    def size
      @ordered_entries.size
    end

    alias length size

    def delete(entry)
      key = to_key(entry)
      bucket = @entry_set[key]
      return nil unless bucket

      # A bucket can only hold more than one entry when duplicates are
      # allowed, so only then is there any ambiguity about *which* one to
      # remove worth resolving by identity/equality. Off, preserve the
      # original by-name-only semantics exactly: whatever is in the
      # (at most one-element) bucket gets removed, regardless of whether it
      # matches `entry` itself - the argument doesn't have to be the exact
      # stored object, just something that resolves to the same key.
      idx =
        if ::Zip.allow_duplicate_entry_names
          bucket.index { |e| e.equal?(entry) } || bucket.index(entry)
        else
          0
        end
      return nil unless idx

      removed = bucket.delete_at(idx)
      @entry_set.delete(key) if bucket.empty?
      @ordered_entries.delete_if { |candidate| candidate.equal?(removed) }
      removed
    end

    def each(&block)
      entries.each(&block)
    end

    def entries
      return @entry_set.sort.to_h.values.flatten(1) if ::Zip.sort_entries

      # A fresh array, matching the previous flatten-copy behaviour; the
      # Entry objects themselves are shared with the name index.
      @ordered_entries.dup
    end

    # deep clone
    def dup
      # Rebuild through the physical sequence rather than the grouped hash
      # values, so interleaved duplicates keep their write order in the copy.
      EntrySet.new(@ordered_entries.map(&:dup))
    end

    def ==(other)
      return false unless other.kind_of?(EntrySet)

      @entry_set.values == other.entry_set.values
    end

    def parent(entry)
      bucket = @entry_set[to_key(entry.parent_as_string)]
      return bucket&.first unless ::Zip.allow_duplicate_entry_names

      bucket ? bucket.dup : []
    end

    def glob(pattern, flags = ::File::FNM_PATHNAME | ::File::FNM_DOTMATCH | ::File::FNM_EXTGLOB)
      entries.filter_map do |entry|
        next nil unless ::File.fnmatch(pattern, entry.name.chomp('/'), flags)

        yield(entry) if block_given?
        entry
      end
    end

    private

    def to_key(entry)
      k = entry.to_s.chomp('/')
      k.downcase! if ::Zip.case_insensitive_match
      k
    end
  end
end

# Copyright (C) 2002, 2003 Thomas Sondergaard
# rubyzip is free software; you can redistribute it and/or
# modify it under the terms of the ruby license.
