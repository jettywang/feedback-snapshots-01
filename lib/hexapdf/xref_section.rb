# -*- encoding: utf-8; frozen_string_literal: true -*-
#
#--
# This file is part of HexaPDF.
#
# HexaPDF - A Versatile PDF Creation and Manipulation Library For Ruby
# Copyright (C) 2014-2026 Thomas Leitner
#
# HexaPDF is free software: you can redistribute it and/or modify it
# under the terms of the GNU Affero General Public License version 3 as
# published by the Free Software Foundation with the addition of the
# following permission added to Section 15 as permitted in Section 7(a):
# FOR ANY PART OF THE COVERED WORK IN WHICH THE COPYRIGHT IS OWNED BY
# THOMAS LEITNER, THOMAS LEITNER DISCLAIMS THE WARRANTY OF NON
# INFRINGEMENT OF THIRD PARTY RIGHTS.
#
# HexaPDF is distributed in the hope that it will be useful, but WITHOUT
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
# FITNESS FOR A PARTICULAR PURPOSE. See the GNU Affero General Public
# License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with HexaPDF. If not, see <http://www.gnu.org/licenses/>.
#
# The interactive user interfaces in modified source and object code
# versions of HexaPDF must display Appropriate Legal Notices, as required
# under Section 5 of the GNU Affero General Public License version 3.
#
# In accordance with Section 7(b) of the GNU Affero General Public
# License, a covered work must retain the producer line in every PDF that
# is created or manipulated using HexaPDF.
#
# If the GNU Affero General Public License doesn't fit your need,
# commercial licenses are available at <https://gettalong.at/hexapdf/>.
#++

require 'hexapdf/utils/object_hash'

module HexaPDF

  # Manages the indirect objects of one cross-reference section or stream.
  #
  # A PDF file can have more than one cross-reference section or stream which are all
  # daisy-chained together. This allows later sections to override entries in prior ones. This is
  # automatically and transparently done by HexaPDF.
  #
  # Note that a cross-reference section may contain a single object number only once.
  #
  # See: HexaPDF::Revision, PDF2.0 s7.5.4, s7.5.8
  class XRefSection < Utils::ObjectHash

    # One entry of a cross-reference section or stream.
    #
    # An entry has the attributes +type+, +oid+, +gen+, +pos+ and +objstm+ and can be created like
    # this:
    #
    #   Entry.new(type, oid, gen, pos, objstm)   -> entry
    #
    # The +type+ attribute can be:
    #
    # :free:: Denotes a free entry.
    #
    # :in_use:: A used entry that resides in the body of the PDF file. The +pos+ attribute defines
    #           the position in the file at which the object can be found.
    #
    # :compressed:: A used entry that resides in an object stream. The +objstm+ attribute contains
    #               the reference to the object stream in which the object can be found and the
    #               +pos+ attribute contains the index into the object stream.
    #
    #               Objects in an object stream always have a generation number of 0!
    #
    # :unknown:: A placeholder for an entry that was referenced by a cross-reference stream (for
    #            example a hybrid-reference file whose stream was truncated) but whose actual data
    #            could not be read. Such an entry is never used as a verified substitute: it only
    #            records the object number. Provenance (source, revision, range) is stored by the
    #            owning XRefSection and accessed through its #entry_source, #entry_revision and
    #            #entry_range methods.
    #
    # See: PDF2.0 s7.5.4, s7.5.8
    Entry = Struct.new(:type, :oid, :gen, :pos, :objstm) do
      def free?
        type == :free
      end

      def in_use?
        type == :in_use
      end

      def compressed?
        type == :compressed
      end

      def unknown?
        type == :unknown
      end

      # Returns +true+ if the entry's data was read from a complete cross-reference table or
      # stream. Entries of type #unknown? are never verified.
      def verified?
        type != :unknown
      end

      def to_s
        case type
        when :free then "xref #{oid},#{gen} type=free"
        when :in_use then "xref #{oid},#{gen} type=normal pos=#{pos}"
        when :compressed then "xref #{oid},#{gen} type=compressed objstm=#{objstm},0 index=#{pos}"
        when :unknown then "xref #{oid} type=unknown"
        end
      end
    end

    # Creates an in-use cross-reference entry. See Entry for details on the arguments.
    def self.in_use_entry(oid, gen, pos)
      Entry.new(:in_use, oid, gen, pos)
    end

    # Creates a free cross-reference entry. See Entry for details on the arguments.
    def self.free_entry(oid, gen)
      Entry.new(:free, oid, gen)
    end

    # Creates a compressed cross-reference entry. See Entry for details on the arguments.
    def self.compressed_entry(oid, objstm, pos)
      Entry.new(:compressed, oid, 0, pos, objstm)
    end

    # Creates an unknown cross-reference entry. Such entries record that an object number was part
    # of a cross-reference stream whose data could not be read completely; they never provide a
    # loadable position.
    def self.unknown_entry(oid)
      Entry.new(:unknown, oid, nil)
    end

    # Make the assignment method private so that only the provided convenience methods can be
    # used.
    private :'[]='

    # Creates a new empty cross-reference section.
    def initialize
      super
      # Entries of type +:unknown+ keyed by object number. Lazily allocated because only truncated
      # hybrid-reference streams produce such entries, so the common path costs nothing.
      @unknown_entries = nil
      # Per-object-number provenance, lazily allocated. A value is either a source symbol
      # (+:table+ or +:stream+, the common hybrid case) or a metadata hash for entries that need
      # extra information such as the range of an unknown entry. Ordinary sections never allocate
      # this, keeping the parsing path free of per-entry overhead.
      @provenance = nil
      # Object numbers whose entry was overridden by the other index of the same revision.
      @overridden_oids = nil
      # Section-level provenance defaults, used when an entry has no explicit metadata.
      @default_source = nil
      @default_revision = nil
    end

    # The default source (+:table+ or +:stream+) assigned to entries that don't carry their own.
    attr_accessor :default_source

    # The default zero-based revision index assigned to entries that don't carry their own.
    attr_accessor :default_revision

    # Returns the source of the given entry, using its explicit metadata or the section's
    # #default_source as fallback.
    def entry_source(entry)
      value = @provenance && @provenance[entry.oid]
      source = value.is_a?(Hash) ? value[:source] : value
      source || default_source
    end

    # Returns the revision index of the given entry, using its explicit metadata or the section's
    # #default_revision as fallback.
    def entry_revision(entry)
      value = @provenance && @provenance[entry.oid]
      revision = value.is_a?(Hash) ? value[:revision] : nil
      revision || default_revision
    end

    # Returns the object-number range recorded for the given entry (used for entries of type
    # +:unknown+), or +nil+ if none was recorded.
    def entry_range(entry)
      value = @provenance && @provenance[entry.oid]
      value.is_a?(Hash) ? value[:range] : nil
    end

    # Returns +true+ if the given entry was overridden by an entry of the other index in the same
    # revision.
    def entry_overridden?(entry)
      !!(@overridden_oids && @overridden_oids.key?(entry.oid))
    end

    # Returns a human readable provenance description for the given entry.
    def entry_provenance(entry)
      source = entry_source(entry)
      revision = entry_revision(entry)
      range = entry_range(entry)
      where = source == :stream ? "cross-reference stream" :
              source == :table ? "cross-reference table" : "cross-reference section"
      rev = " of revision #{revision + 1}" if revision
      rng = ", object-number range #{range[0]}..#{range[1]}" if range
      "#{where}#{rev}#{rng}"
    end

    # Records that the object number's entry originated from the given source. Stored as a bare
    # symbol to avoid allocating a metadata hash for the common hybrid-reference case.
    def mark_source(oid, source)
      (@provenance ||= {})[oid] = source
    end

    # Stores provenance metadata (for example the range of an unknown entry) for the object number.
    def set_provenance(oid, **metadata)
      existing = @provenance && @provenance[oid]
      base = existing.is_a?(Hash) ? existing : {}
      base[:source] = existing if existing.is_a?(Symbol)
      (@provenance ||= {})[oid] = base.merge!(metadata)
    end

    # Marks the object number as having been overridden by the other index of the same revision.
    def mark_overridden(oid)
      (@overridden_oids ||= {})[oid] = true
    end

    # Marks this XRefSection object as being the first cross-reference section in a PDF file.
    #
    # This has the consequence that only a single sub-section starting a zero is created.
    def mark_as_initial_section!
      @initial_section = true
      add_free_entry(0, 65535)
    end

    # Adds an in-use entry to the cross-reference section.
    #
    # See: ::in_use_entry
    def add_in_use_entry(oid, gen, pos)
      self[oid, gen] = self.class.in_use_entry(oid, gen, pos)
    end

    # Adds a free entry to the cross-reference section.
    #
    # See: ::free_entry
    def add_free_entry(oid, gen)
      self[oid, gen] = self.class.free_entry(oid, gen)
    end

    # Adds a compressed entry to the cross-reference section.
    #
    # See: ::compressed_entry
    def add_compressed_entry(oid, objstm, pos)
      self[oid, 0] = self.class.compressed_entry(oid, objstm, pos)
    end

    # Adds an unknown entry to the cross-reference section, optionally together with provenance
    # metadata. Unknown entries are kept separately from verified entries, so adding one never
    # replaces an existing entry. See: ::unknown_entry
    def add_unknown_entry(oid, **provenance)
      (@unknown_entries ||= {})[oid] = self.class.unknown_entry(oid)
      set_provenance(oid, **provenance) unless provenance.empty?
    end

    # Returns +true+ if there is an unknown entry for the given object number.
    def unknown_entry?(oid)
      @unknown_entries && @unknown_entries.key?(oid)
    end

    # Returns the unknown entry for the given object number, or +nil+ if there is none.
    def unknown_entry(oid)
      @unknown_entries && @unknown_entries[oid]
    end

    # Yields every unknown entry as +oid, entry+ (or returns an enumerator).
    def each_unknown_entry
      return to_enum(__method__) unless block_given?
      @unknown_entries&.each {|oid, entry| yield(oid, entry) }
      self
    end

    # Deletes the verified and, if present, the unknown entry (and its provenance) for the given
    # object number.
    def delete(oid)
      @unknown_entries&.delete(oid)
      @provenance&.delete(oid)
      @overridden_oids&.delete(oid)
      super
    end

    # Returns the biggest object number of any verified or unknown entry, or zero if the section is
    # empty.
    def max_oid
      unknown_max = @unknown_entries ? (@unknown_entries.keys.max || 0) : 0
      (super > unknown_max ? super : unknown_max)
    end

    # Merges the entries from the given cross-reference section into this one.
    #
    # If an entry for the same object number already exists, it is replaced and the object number is
    # flagged as overridden. Entries of type +:unknown+ never replace a verified entry (see
    # #merge_complementary!).
    def merge!(xref_section)
      xref_section.each do |oid, gen, entry|
        existing = @table[oid]
        mark_overridden(oid) if existing && !existing.equal?(entry)
        self[oid, gen] = entry
      end
    end

    # Merges a complementary cross-reference section (e.g. the cross-reference stream of a
    # hybrid-reference revision) into this section.
    #
    # The semantics follow PDF2.0 s7.5.8.4 for hybrid-reference files:
    #
    # * Entries that exist only in one of the two sections are taken over as-is, thus preserving
    #   the complementary nature of the two indexes.
    # * For object numbers represented in both sections, the verified entries of the given
    #   (cross-reference stream) section take precedence and override the entries of this
    #   (cross-reference table) section.
    # * Entries of type +:unknown+ never override a verified entry because their data could not be
    #   read. They are always recorded together with their provenance (revision and range) so that
    #   the unreadable part of the stream stays visible and is never silently treated as a verified
    #   substitute. Use #unknown_entry and #each_unknown_entry to access them.
    def merge_complementary!(other)
      @default_source ||= other.default_source
      @default_revision ||= other.default_revision
      stream_source = other.default_source
      other.each do |oid, gen, entry|
        existing = @table[oid]
        if existing && (existing.in_use? || existing.compressed?)
          # Both indexes provide a usable entry for the same object number; the stream entry wins.
          mark_overridden(oid)
        end
        self[oid, gen] = entry
        # A bare source symbol is enough for the common stream entry; no metadata hash is created.
        mark_source(oid, stream_source) if stream_source
      end
      transfer_unknown_provenance(other)
      other.each_unknown_entry do |oid, entry|
        # Keep the first unresolved entry per object number; a verified table entry still wins for
        # object resolution but the unresolved stream range stays discoverable.
        (@unknown_entries ||= {})[oid] ||= entry
      end
    end

    private

    # Copies the explicit metadata hashes (e.g. the range recorded for unknown entries) from the
    # other section. Done after the verified-entry merge so that these hashes are not overwritten by
    # bare source symbols.
    def transfer_unknown_provenance(other)
      other_provenance = other.instance_variable_get(:@provenance)
      return unless other_provenance
      other_provenance.each do |oid, value|
        next unless value.is_a?(Hash)
        existing = @provenance && @provenance[oid]
        base = existing.is_a?(Hash) ? existing : {}
        (@provenance ||= {})[oid] = value.merge(base)
      end
    end

    public

    # :call-seq:
    #   xref_section.each_subsection {|sub| block }   -> xref_section
    #   xref_section.each_subsection                  -> Enumerator
    #
    # Calls the given block once for every subsection of this cross-reference section. Each
    # yielded subsection is a sorted array of cross-reference entries.
    #
    # If this section contains no objects, a single empty array is yielded (corresponding to a
    # subsection with zero elements).
    #
    # The subsections are dynamically generated based on the object numbers in this section. In case
    # the section was marked as the initial section (see #mark_as_initial_section!) only a single
    # subsection is yielded.
    def each_subsection
      return to_enum(__method__) unless block_given?

      temp = []
      sorted_oids = oids.sort
      expected_next_oid = sorted_oids[0]
      sorted_oids.each do |oid|
        if expected_next_oid != oid
          if @initial_section
            expected_next_oid.upto(oid - 1) do |free_oid|
              temp << self.class.free_entry(free_oid, 0)
            end
          else
            yield(temp)
            temp = []
          end
        end
        temp << self[oid]
        expected_next_oid = oid + 1
      end
      yield(temp)
      self
    end

  end

end
