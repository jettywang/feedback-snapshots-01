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

require 'hexapdf/dictionary'
require 'hexapdf/error'

module HexaPDF
  module Type

    # Represents a node in the page tree of the PDF's document.
    #
    # The page tree is a tree structure containing page tree nodes for the root and intermediate
    # nodes and page objects for the leaf nodes (see Page). The root node of the page tree is
    # linked via the /Pages entry in the Catalog.
    #
    # All operations except #add_page on the page tree are rather expensive because page tree
    # nodes and page objects can be mixed. This means that for finding a page at a specific index
    # we have to go through all objects that come before it.
    #
    # Page indices are zero-based, not one-based. Therefore the first page has an index of 0!
    #
    # Since the page tree needs a certain structure it is not advised to directly modify page tree
    # nodes. The validation feature can correct most problems but until the page tree is in order
    # the methods may not work correctly!
    #
    # Newly created pages use the 'page.default_media_box' configuration option for the /MediaBox
    # value. If an inherited /Resources dictionary does *not* exist, an empty one is created for
    # the page.
    #
    # See: PDF2.0 s7.7.3.2, Page
    class PageTreeNode < Dictionary

      define_type :Pages

      define_field :Type,   type: Symbol, required: true, default: type
      define_field :Parent, type: Dictionary, indirect: true
      define_field :Kids,   type: PDFArray, required: true, default: []
      define_field :Count,  type: Integer, required: true, default: 0

      # Inheritable page fields
      define_field :Resources, type: :XXResources
      define_field :MediaBox,  type: Rectangle
      define_field :CropBox,   type: Rectangle
      define_field :Rotate,    type: Integer

      # Returns +true+ since page tree objects must always be indirect.
      def must_be_indirect?
        true
      end

      # Returns the number of pages under this page tree.
      #
      # *Note*: If this methods is not called on the root object of the page tree, the returned
      # number is not the total number of pages in the document!
      def page_count
        self[:Count]
      end

      # Returns the page for the zero-based index or +nil+ if no such page exists.
      #
      # Negative indices count backwards from the end, i.e. -1 is the last page.
      #
      # The index is checked against the advertised /Count first, so out-of-range indices return
      # +nil+ as before. For an index inside the advertised range, the tree is traversed with a
      # readability and revision boundary check: every referenced kid must resolve to an actual
      # page or page-tree node. If a kid is missing, free, unreadable or of an invalid type, a
      # HexaPDF::PageTreeError is raised that names the revision and the logical page range of
      # the damaged part. Objects that are legitimately inherited from an older revision because
      # the newer revision does not override them remain usable (shared/unchanged nodes).
      def page(index)
        index = self[:Count] + index if index < 0
        return nil if index < 0 || index >= self[:Count]

        locate_page(index, 0)
      end

      # Inserts the page or a new empty page at the zero-based index and returns it.
      #
      # Negative indices count backwards from the end, i.e. -1 is the last page. When using
      # negative indices, the page will be inserted after that element. So using an index of -1
      # will insert the page after the last page.
      #
      # Must be called on the root of the page tree, otherwise the /Count entries are not
      # correctly updated!
      #
      # If an existing page is inserted, it may be necessary to use Page#copy_inherited_values
      # before insertion so that the page dictionary contains all necessary information.
      def insert_page(index, page = nil)
        page ||= new_page
        index = self[:Count] + index + 1 if index < 0

        if index >= self[:Count]
          self[:Kids] << page
          page[:Parent] = self
          page[:Resources] ||= {}
        else
          self[:Kids].each_with_index do |kid, kid_index|
            if index == 0
              self[:Kids].insert(kid_index, page)
              page[:Parent] = self
              break
            elsif kid.type == :Page
              index -= 1
            elsif index <= kid[:Count]
              kid.insert_page(index, page)
              break
            else
              index -= kid[:Count]
            end
          end
        end

        self[:Count] += 1

        page
      end

      # Adds the page or a new empty page at the end and returns it.
      #
      # See: #insert_page
      def add_page(page = nil)
        insert_page(-1, page)
      end

      # :call-seq:
      #   pages.delete_page(page)
      #   pages.delete_page(index)
      #
      # Deletes the given page or the page at the position specified by the zero-based index from
      # the page tree and the document.
      #
      # Negative indices count backwards from the end, i.e. -1 is the last page.
      def delete_page(page)
        page = self.page(page) if page.kind_of?(Integer)
        return unless page && !page.null? && page[:Parent]

        parent = page[:Parent]
        index = parent[:Kids].index(page)

        if index
          ancestors = page.ancestor_nodes
          return nil unless ancestors.include?(self)

          page[:Parent][:Kids].delete_at(index)
          page.delete(:Parent)
          document.delete(page)
          ancestors.each {|node| node[:Count] -= 1 }
        else
          raise HexaPDF::Error, "Given page not found in page tree"
        end
      end

      # :call-seq:
      #   pages.move_page(page, to_index)
      #   pages.move_page(index, to_index)
      #
      # Moves the given page or the page at the position specified by the zero-based index to the
      # +to_index+ position.
      #
      # If the page that should be moved, doesn't exist or is invalid, an error is raised.
      #
      # Negative indices count backwards from the end, i.e. -1 is the last page. When using a
      # negative index, the page will be moved after that element. So using an index of -1 will
      # move the page after the last page.
      def move_page(page, to_index)
        page = self.page(page) if page.kind_of?(Integer)
        if page.nil? || page.null? || !page[:Parent] ||
            !(ancestors = page.ancestor_nodes).include?(self)
          raise HexaPDF::Error, "The page to be moved doesn't exist in this page tree"
        end

        parent = page[:Parent]
        prev_index = page.index
        prev_kid_index = parent[:Kids].index(page)
        if to_index < 0
          to_index = self[:Count] + to_index + 1
        elsif prev_index < to_index
          to_index += 1
        end

        insert_page(to_index, page)

        ancestors.each {|node| node[:Count] -= 1 }
        if page[:Parent] == parent
          if prev_index < to_index
            parent[:Kids].delete_at(prev_kid_index)
          else
            parent[:Kids].delete_at(prev_kid_index + 1)
          end
        else
          parent[:Kids].delete(page)
        end
      end

      # :call-seq:
      #   pages.each_page {|page| block }   -> pages
      #   pages.each_page                   -> Enumerator
      #
      # Iterates over all pages that are beneath this page tree node, from the first to the last
      # page.
      #
      # Unlike a bare structural traversal, every yielded page is verified to be a readable page
      # object. A damaged or inconsistent tree raises HexaPDF::PageTreeError with the responsible
      # revision and logical page range instead of yielding +nil+, an invalid object or a page
      # inherited from an older revision to fill a missing slot.
      def each_page(&block)
        return to_enum(__method__) unless block_given?

        verified_count = walk_each_page(0, &block)
        if verified_count != page_count.to_i
          raise page_tree_error(:count_mismatch,
                                "Page tree node (#{oid},#{gen}) advertises /Count=#{page_count} " \
                                "but only #{verified_count} readable page(s) are reachable",
                                page_index: [verified_count, page_count.to_i - 1].min,
                                page_range: [verified_count, page_count.to_i - 1])
        end

        self
      end

      # :call-seq:
      #   pages.each_verified_page {|page| block }   -> pages
      #   pages.each_verified_page                   -> Enumerator
      #
      # Verifies the whole page tree and then iterates over all readable pages in document
      # order. If the tree contains a missing, free, unreadable or invalid kid or a /Count
      # mismatch, the first HexaPDF::PageTreeError encountered is raised.
      #
      # Use #audit_page_tree when all diagnostics should be collected instead of failing fast.
      def each_verified_page(&block)
        return to_enum(__method__) unless block_given?

        audit = audit_page_tree
        audit.errors.each {|error| raise error }
        audit.pages.each {|entry| yield(entry.page) }
        self
      end

      # Returns all readable pages of the tree as an array after verifying the complete tree.
      #
      # Raises HexaPDF::PageTreeError if the advertised page range cannot be mapped to readable
      # page content.
      def verified_pages
        audit = audit_page_tree
        audit.errors.each {|error| raise error }
        audit.pages.map(&:page)
      end

      # Audits the page tree without raising and returns a PageTreeAudit containing the readable
      # page descriptors (with their logical index and revision provenance) and all encountered
      # PageTreeError diagnostics.
      #
      # The audit establishes the consistent boundary between the advertised /Count range and the
      # actually readable pages: references that are legitimately provided by an older revision
      # because the current revision did not change the object are accepted and tagged with
      # that older revision; a child claimed by the current revision but unreadable is reported
      # against the current revision and range instead of being replaced by an old same-numbered
      # object.
      def audit_page_tree
        audit = PageTreeAudit.new(self)
        collect_audit_pages(0, audit)
        declared = page_count.to_i
        if audit.pages.size != declared &&
            audit.errors.none? {|error| error.reason == :count_mismatch }
          audit.add_error(page_tree_error(
            :count_mismatch,
            "Page tree node (#{oid},#{gen}) advertises /Count=#{declared} but only " \
            "#{audit.pages.size} readable page(s) are reachable",
            page_index: audit.pages.size,
            page_range: [audit.pages.size, declared - 1]))
        end
        audit
      end

      private

      # Structured result of resolving one raw /Kids entry.
      ResolvedKid = Struct.new(:object, :revision, :revision_index, :xref_offset, :entry,
                               keyword_init: true)

      # One verified page descriptor produced by #audit_page_tree.
      PageEntry = Struct.new(:index, :page, :oid, :gen, :revision_index, :xref_offset,
                            keyword_init: true)

      # Iterates the raw /Kids array without the automatic reference resolution/caching of
      # HexaPDF::PDFArray so that revision provenance and readability can be checked explicitly.
      def raw_kids
        kids = self[:Kids]
        kids.kind_of?(HexaPDF::PDFArray) ? kids.value : Array(kids)
      end

      # Builds a PageTreeError anchored at this node.
      def page_tree_error(reason, message, revision: nil, revision_index: nil, xref_offset: nil,
                          kid_reference: nil, page_index: nil, page_range: nil, load_error: nil)
        if revision.nil? && !oid.nil? && oid != 0
          revision = document.revisions.all.reverse_each.find {|rev| rev.xref(oid) } ||
            document.revisions.current
        end
        revision_index ||= revision && document.revisions.all.index(revision)
        xref_offset ||= revision&.xref_offset
        HexaPDF::PageTreeError.new(
          message, reason: reason, revision: revision,
          revision_index: revision_index,
          xref_offset: xref_offset, node: self, kid_reference: kid_reference,
          page_index: page_index, page_range: page_range, load_error: load_error)
      end

      protected

      # Locates the page at +local_index+ (relative to this node's subtree). +base_index+ is the
      # global logical page index at which this node's subtree starts, used for diagnostics.
      # +seen+ tracks the node wrappers on the current path to detect cyclic page trees.
      def locate_page(local_index, base_index, seen = {})
        if seen.key?(self)
          raise page_tree_error(:cycle, "Cyclic reference detected in page tree node (#{oid},#{gen})",
                                page_index: base_index, page_range: [base_index, base_index])
        end
        seen[self] = true

        kids_array = raw_kids
        local_cursor = 0
        kids_array.each_with_index do |raw_kid, kid_index|
          kid_start = base_index + local_cursor
          resolved = resolve_tree_kid(raw_kid, kid_start)
          kids_array[kid_index] = resolved.object if raw_kid.kind_of?(HexaPDF::Reference)
          kid = resolved.object

          if kid.is_a?(HexaPDF::Type::Page)
            return kid if local_index == local_cursor
            local_cursor += 1
          elsif kid.is_a?(PageTreeNode)
            kid_span = kid.page_count.to_i
            if local_index < local_cursor + kid_span
              return kid.locate_page(local_index - local_cursor, kid_start, seen)
            end
            local_cursor += kid_span
          else
            raise page_tree_error(:invalid_kid,
                                  "Kid at logical page index #{kid_start} is neither a page " \
                                  "nor a page tree node (#{kid.class})",
                                  page_index: kid_start, page_range: [kid_start, kid_start])
          end
        end

        raise page_tree_error(
          :count_mismatch,
          "Index #{local_index} is within /Count=#{page_count} of page tree node " \
          "(#{oid},#{gen}) but the /Kids tree does not cover it",
          page_index: base_index + local_index,
          page_range: [base_index, base_index + page_count.to_i - 1])
      end

      # Walks this node's subtree in document order, yielding each verified page. Returns the
      # number of yielded pages. +base_index+ is the global start index of this subtree.
      def walk_each_page(base_index, seen = {}, &block)
        if seen.key?(self)
          raise page_tree_error(:cycle, "Cyclic reference detected in page tree node (#{oid},#{gen})",
                                page_index: base_index, page_range: [base_index, base_index])
        end
        seen[self] = true

        kids_array = raw_kids
        local_cursor = 0
        kids_array.each_with_index do |raw_kid, kid_index|
          kid_start = base_index + local_cursor
          resolved = resolve_tree_kid(raw_kid, kid_start)
          kids_array[kid_index] = resolved.object if raw_kid.kind_of?(HexaPDF::Reference)
          kid = resolved.object

          if kid.is_a?(HexaPDF::Type::Page)
            yield(kid)
            local_cursor += 1
          elsif kid.is_a?(PageTreeNode)
            local_cursor += kid.walk_each_page(kid_start, seen, &block)
          else
            raise page_tree_error(:invalid_kid,
                                  "Kid at logical page index #{kid_start} is neither a page " \
                                  "nor a page tree node (#{kid.class})",
                                  page_index: kid_start, page_range: [kid_start, kid_start])
          end
        end
        local_cursor
      end

      # Collects audit descriptors/errors for this node's subtree without raising. The cursor
      # advances by the advertised span of each kid so descriptor indices stay aligned with the
      # logical page positions even when an earlier kid is damaged.
      def collect_audit_pages(base_index, audit, seen = {})
        if seen.key?(self)
          audit.add_error(page_tree_error(
            :cycle, "Cyclic reference detected in page tree node (#{oid},#{gen})",
            page_index: base_index, page_range: [base_index, base_index]))
          return 0
        end
        seen[self] = true

        kids_array = raw_kids
        local_cursor = 0
        kids_array.each_with_index do |raw_kid, kid_index|
          kid_start = base_index + local_cursor
          begin
            resolved = resolve_tree_kid(raw_kid, kid_start)
          rescue HexaPDF::PageTreeError => error
            audit.add_error(error)
            # A reference that cannot be resolved is most often a single missing page slot; the
            # recorded diagnostic carries the precise start index and revision.
            local_cursor += 1
            next
          end

          kids_array[kid_index] = resolved.object if raw_kid.kind_of?(HexaPDF::Reference)
          kid = resolved.object
          if kid.is_a?(HexaPDF::Type::Page)
            revision_index = resolved.revision_index
            xref_offset = resolved.xref_offset
            if revision_index.nil? && kid.oid.to_i > 0
              revision_index, xref_offset = provenance_for_oid(kid.oid)
            end
            audit.add_page(PageEntry.new(
                             index: kid_start, page: kid, oid: kid.oid, gen: kid.gen,
                             revision_index: revision_index, xref_offset: xref_offset))
            local_cursor += 1
          elsif kid.is_a?(PageTreeNode)
            kid_span = kid.page_count.to_i
            begin
              kid.collect_audit_pages(kid_start, audit, seen)
            rescue HexaPDF::PageTreeError => error
              audit.add_error(error)
            end
            local_cursor += kid_span
          else
            audit.add_error(page_tree_error(
              :invalid_kid,
              "Kid at logical page index #{kid_start} is neither a page nor a page tree " \
              "node (#{kid.class})",
              page_index: kid_start, page_range: [kid_start, kid_start]))
            local_cursor += 1
          end
        end
        local_cursor
      end

      # Returns the zero-based revision index and xref offset of the newest revision that claims
      # the given object number. Used to annotate already-resolved (cached) kids in audit output.
      def provenance_for_oid(oid)
        document.revisions.all.each_with_index.reverse_each do |rev, index|
          entry = rev.xref(oid)
          return [index, rev.xref_offset] if entry
        end
        [document.revisions.all.size - 1, document.revisions.current.xref_offset]
      end

      private

      # Resolves one raw /Kids entry and enforces the readability/revision boundary.
      #
      # Returns a ResolvedKid. Raises HexaPDF::PageTreeError for entries that cannot back a page
      # slot.
      def resolve_tree_kid(raw_kid, start_index)
        case raw_kid
        when HexaPDF::Reference
          resolve_reference_kid(raw_kid, start_index)
        when HexaPDF::Object
          if raw_kid.null? || raw_kid.value.nil?
            raise page_tree_error(:invalid_kid, "Kid object is null at logical page index " \
                                                 "#{start_index}",
                                  page_index: start_index, page_range: [start_index, start_index])
          end
          # Provenance is resolved lazily by the audit collector via #provenance_for_oid so that
          # write-back cached kids keep their original (possibly older) source revision.
          ResolvedKid.new(object: raw_kid)
        when Hash
          ResolvedKid.new(object: document.wrap(raw_kid))
        else
          raise page_tree_error(:invalid_kid,
                               "Kid entry at logical page index #{start_index} has unsupported " \
                               "type #{raw_kid.class}",
                               page_index: start_index, page_range: [start_index, start_index])
        end
      end

      # Resolves an indirect kid reference with explicit revision provenance.
      def resolve_reference_kid(ref, start_index)
        revisions = document.revisions.all
        claim_rev = nil
        claim_entry = nil
        claim_index = nil

        revisions.each_with_index.reverse_each do |rev, index|
          entry = rev.xref(ref)
          entry ||= rev.xref(ref.oid) if ref.respond_to?(:oid)
          if entry
            claim_rev, claim_entry, claim_index = rev, entry, index
            break
          end
        end

        anchor_rev = claim_rev || document.revisions.current
        anchor_index = claim_index || revisions.size - 1

        if claim_entry.nil?
          raise page_tree_error(
            :missing_object,
            "Kid reference (#{ref.oid},#{ref.gen}) at logical page index #{start_index} is " \
            "not present in any of the #{revisions.size} revision(s)",
            revision: anchor_rev, revision_index: anchor_index,
            xref_offset: anchor_rev&.xref_offset, kid_reference: ref,
            page_index: start_index, page_range: [start_index, start_index])
        end

        if claim_entry.free?
          raise page_tree_error(
            :free_object,
            "Kid reference (#{ref.oid},#{ref.gen}) at logical page index #{start_index} is " \
            "marked free in revision #{claim_index + 1} (xref offset " \
            "#{claim_rev.xref_offset.inspect}); a free object cannot back a page slot",
            revision: claim_rev, revision_index: claim_index,
            xref_offset: claim_rev.xref_offset, kid_reference: ref,
            page_index: start_index, page_range: [start_index, start_index])
        end

        # Strict load through the claiming revision without the parser's whole-file
        # reconstruction fallback. Otherwise a broken child claimed by one revision could
        # silently be replaced by a same-numbered object inherited from an older revision.
        # Legitimate cross-revision sharing (no entry in the newer revision) finds the claim in
        # the older revision and loads that unchanged object normally. The result is cached in
        # the claiming revision so later dereferences reuse it.
        begin
          kid = claim_rev.load_entry_strict(claim_entry)
        rescue HexaPDF::MalformedPDFError => load_error
          raise page_tree_error(
            :unreadable_object,
            "Kid reference (#{ref.oid},#{ref.gen}) at logical page index #{start_index} " \
            "is claimed by revision #{claim_index + 1} (xref offset " \
            "#{claim_rev.xref_offset.inspect}) but is not readable: #{load_error.message}",
            revision: claim_rev, revision_index: claim_index,
            xref_offset: claim_rev.xref_offset, kid_reference: ref,
            page_index: start_index, page_range: [start_index, start_index],
            load_error: load_error)
        end

        if kid.nil? || (kid.kind_of?(HexaPDF::Object) && kid.null?)
          raise page_tree_error(
            :unreadable_object,
            "Kid reference (#{ref.oid},#{ref.gen}) at logical page index #{start_index} " \
            "dereferences to a null object in revision #{claim_index + 1}",
            revision: claim_rev, revision_index: claim_index,
            xref_offset: claim_rev.xref_offset, kid_reference: ref,
            page_index: start_index, page_range: [start_index, start_index])
        end

        ResolvedKid.new(object: kid, revision: claim_rev, revision_index: claim_index,
                        xref_offset: claim_rev.xref_offset, entry: claim_entry)
      end

      # Returns a new page object, correctly initialized using the document's configuration options.
      def new_page
        box = config['page.default_media_box']
        if box.kind_of?(Symbol)
          box = Page.media_box(box, orientation: config['page.default_media_orientation'])
        end
        document.add({Type: :Page, MediaBox: box})
      end

      # Ensures that the /Count and /Parent fields of the whole page tree are set up correctly and
      # that there is at least one page node. This is therefore only done for the root node of the
      # page tree!
      def perform_validation(&block)
        super
        return unless document.catalog[:Pages] == self

        validate_node = lambda do |node|
          count = 0
          node[:Kids].reject! do |kid|
            if !kid.kind_of?(HexaPDF::Object) || kid.null? ||
                (kid.type != :Page && kid.type != :Pages)
              yield("Invalid object in page tree node", true)
              next true
            elsif kid.type == :Page
              count += 1
            else
              count += validate_node.call(kid)
            end
            if kid[:Parent] != node
              yield("Field Parent of page tree node (#{kid.oid},#{kid.gen}) is invalid", true)
              kid[:Parent] = node
            end
            false
          end
          if node[:Count] != count
            yield("Field Count of page tree node (#{node.oid},#{node.gen}) is invalid", true)
            node[:Count] = count
          end
          count
        end

        validate_node.call(self)

        if self[:Count] == 0
          yield("A PDF document needs at least one page", true)
          add_page.validate(&block)
        end
      end

    end

    # Result of a non-raising PageTreeNode#audit_page_tree call.
    #
    # An audit pairs the advertised page count with the list of page descriptors that actually
    # resolve to readable page objects. Each descriptor is a PageTreeNode::PageEntry with the
    # logical zero-based +index+, the +page+ object, its object number/generation and the
    # +revision_index+ and +xref_offset+ of the revision that supplied it.
    #
    # All problems encountered are collected as HexaPDF::PageTreeError instances in #errors;
    # #healthy? is +true+ only when there are no errors and the number of verified pages equals
    # the root node's advertised /Count.
    class PageTreeAudit

      # The audited root page tree node.
      attr_reader :root

      # The root node's advertised /Count value.
      attr_reader :declared_count

      # The verified page descriptors, in document order.
      attr_reader :pages

      # The collected page tree diagnostics.
      attr_reader :errors

      # Creates a new audit result for the given root page tree node.
      def initialize(root)
        @root = root
        @declared_count = root.page_count.to_i
        @pages = []
        @errors = []
      end

      # Adds a verified page descriptor.
      def add_page(entry)
        @pages << entry
      end

      # Adds a page tree diagnostic.
      def add_error(error)
        @errors << error
      end

      # Returns +true+ if the whole advertised page range maps to readable pages without any
      # diagnostic.
      def healthy?
        @errors.empty? && @pages.size == @declared_count
      end

    end

  end
end
