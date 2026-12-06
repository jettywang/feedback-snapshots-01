# frozen_string_literal: true
require_relative "spec_helper"
require_relative "fiddle_sqlite_helper"

# Acceptance test for the ticket app's batch viewer, which reads a ticket's
# permission grants through Sequel's dataset associations instead of walking
# each model instance one by one.
#
# The security property under test is that the batch path (an association
# Dataset over a page of root tickets) enforces the exact same role and
# record scope as the original per-instance path (each ticket's association
# entry point).  Both paths are driven through a real, in-memory SQLite
# database (see fiddle_sqlite_helper.rb) so the assertions run actual SQL,
# count the real number of round trips, and never stub result sets.
describe "Ticket batch viewer permission acceptance" do
  # A viewer is identified by the staff record it acts as.  Internal
  # auditors hold a role that grants them internal-only relations; everyone
  # else is restricted to the generally visible ones.  #scope applies one
  # and the same permission rule to any grant dataset, regardless of which
  # association path produced it.
  class Viewer
    attr_reader :staff_id, :role

    def initialize(staff_id, role)
      @staff_id = staff_id
      @role = role
    end

    def internal_auditor?
      role == :internal_auditor
    end

    def scope(grant_dataset)
      return grant_dataset if internal_auditor?
      grant_dataset.where(:internal_audit_only => false)
    end
  end

  before do
    @db = Sequel.fiddle_sqlite

    @db.create_table!(:staff) do
      primary_key :id
      String :name, :null => false
      String :role, :null => false
    end

    @db.create_table!(:tickets) do
      primary_key :id
      String :key, :null => false
      String :status, :null => false
      foreign_key :assignee_id, :staff
    end

    # Join/relation table.  Each row is one grant relation between a ticket
    # and the staff member who may access it.  internal_audit_only scopes the
    # relation to internal auditors; it is a property of the relation, not of
    # the ticket or the staff member.
    @db.create_table!(:ticket_grants) do
      primary_key :id
      foreign_key :ticket_id, :tickets, :null => false
      foreign_key :staff_id, :staff, :null => false
      TrueClass :internal_audit_only, :null => false, :default => false
    end

    @staff = Class.new(Sequel::Model(@db[:staff])) do
      self.dataset = @db[:staff]
    end
    @staff.plugin :dataset_associations

    @ticket = Class.new(Sequel::Model(@db[:tickets])) do
      self.dataset = @db[:tickets]
    end
    @ticket.plugin :dataset_associations

    @grant = Class.new(Sequel::Model(@db[:ticket_grants])) do
      self.dataset = @db[:ticket_grants]
    end
    @grant.plugin :dataset_associations

    # The original, per-instance association entry point: ticket#ticket_grants
    # (and the underlying ticket#ticket_grants_dataset).
    @ticket.one_to_many :ticket_grants, :class => @grant, :key => :ticket_id
    @grant.many_to_one :ticket, :class => @ticket, :key => :ticket_id
    @grant.many_to_one :staff, :class => @staff, :key => :staff_id

    # The same handler staff member referenced by both approved tickets.
    @db[:staff].multi_insert([
      { :id => 7, :name => "Maya", :role => "handler" },
      { :id => 8, :name => "Devon", :role => "internal_auditor" }
    ])

    # Two approved tickets assigned to the same handler, plus a third ticket
    # in a non-approved state that must never enter the approved roots.
    @db[:tickets].multi_insert([
      { :id => 1, :key => "T-100", :status => "approved", :assignee_id => 7 },
      { :id => 2, :key => "T-200", :status => "approved", :assignee_id => 7 },
      { :id => 3, :key => "T-300", :status => "draft", :assignee_id => 7 }
    ])

    # Two grant relations on the two approved tickets for the same handler:
    # one generally visible, one reserved for internal audit.  A third grant
    # hangs off the draft ticket and must stay out of every approved result.
    @db[:ticket_grants].multi_insert([
      { :id => 11, :ticket_id => 1, :staff_id => 7, :internal_audit_only => false },
      { :id => 12, :ticket_id => 2, :staff_id => 7, :internal_audit_only => true },
      { :id => 13, :ticket_id => 3, :staff_id => 7, :internal_audit_only => false }
    ])

    @handler = Viewer.new(7, :handler)
    @auditor = Viewer.new(8, :internal_auditor)

    # The approved roots a reviewer actually pages through.
    @approved_roots = @ticket.where(:status => "approved").order(:id)

    # Ticket primary key -> business key, built once up front.  Identity is
    # read off the grant's own foreign key column so resolving a relation
    # never issues a lazy per-row association query; that keeps the measured
    # query counts honest for both access paths.
    @ticket_key_by_id = @ticket.order(:id).all.to_h { |ticket| [ticket.id, ticket.key] }
  end

  # Identity of a relation is the pair (ticket business key, grant relation
  # key).  Using the pair means two grants that point at the same ticket (or
  # the same staff) are never mistaken for a single relation.  Both values
  # come straight off the grant row, without traversing an association.
  def relation_identity(grant)
    [@ticket_key_by_id.fetch(grant.ticket_id), grant.id]
  end

  # Original access path: open each root model instance and take the
  # association entry point, applying the viewer's scope.
  def per_instance_relations(viewer, roots)
    roots.flat_map do |ticket|
      viewer.scope(ticket.ticket_grants_dataset).order(:id).map { |grant| relation_identity(grant) }
    end
  end

  # New batch access path: the association Dataset over the whole root set,
  # applying the identical viewer scope.
  def batch_relations(viewer, root_dataset)
    viewer.scope(root_dataset.ticket_grants).order(:id).map { |grant| relation_identity(grant) }
  end

  it "exposes the independently specified permission relations on both association paths" do
    # The permission list is derived straight from the relation table using
    # the viewer's record scope, independent of either access path.  It is the
    # reference both paths must agree with.
    visible_grant_ids = lambda do |viewer|
      relation_scope = @db[:ticket_grants]
      relation_scope = relation_scope.where(:internal_audit_only => false) unless viewer.internal_auditor?
      relation_scope.
        join(:tickets, :id => :ticket_id).
        where(Sequel[:tickets][:status] => "approved").
        order(Sequel[:ticket_grants][:id]).
        select(
          Sequel[:ticket_grants][:id].as(:grant_id),
          Sequel[:ticket_grants][:ticket_id].as(:ticket_id)
        ).
        map { |row| [@ticket_key_by_id.fetch(row[:ticket_id]), row[:grant_id]] }
    end

    expected_for_handler = [["T-100", 11]]
    expected_for_auditor = [["T-100", 11], ["T-200", 12]]

    roots = @approved_roots.all

    # One assertion block binds together: the independently listed permission
    # relations, the relations the per-instance path really returns, the ones
    # the batch Dataset really returns, and the number of queries each path
    # issues.
    [
      [@handler, expected_for_handler],
      [@auditor, expected_for_auditor]
    ].each do |viewer, expected|
      # Independent permission listing.
      permission_list = visible_grant_ids.call(viewer)
      permission_list.must_equal expected

      # Per-instance association entry point, measured fresh.
      @db.reset_query_count
      instance_relations = per_instance_relations(viewer, roots)
      instance_queries = @db.query_count

      # Association Dataset batch path, measured fresh.
      @db.reset_query_count
      dataset_relations = batch_relations(viewer, @approved_roots)
      dataset_queries = @db.query_count

      permission_list.must_equal expected
      instance_relations.must_equal expected
      dataset_relations.must_equal expected
      instance_relations.must_equal dataset_relations
      instance_relations.must_equal permission_list

      # The batch viewer must not fall back to one query per root: it loads
      # every visible relation in a single round trip, while the original
      # per-instance path issues one query for each of the two roots.
      dataset_queries.must_equal 1
      instance_queries.must_equal roots.length
      dataset_queries.must_be :<, instance_queries
    end
  end

  it "keeps two relations distinct even when the ticket and staff keys coincide" do
    # Point both grants at the same ticket and the same handler, differing
    # only by relation key and audit flag.  The pair-based identity must keep
    # them as two relations rather than collapsing them into one.
    @db[:ticket_grants].where(:id => 12).update(:ticket_id => 1)

    roots = @approved_roots.all
    auditor_relations = batch_relations(@auditor, @approved_roots)

    expected = [[11, 1], [12, 1]].map { |grant_id, ticket_id|
      [@ticket_key_by_id.fetch(ticket_id), grant_id]
    }

    auditor_relations.must_equal expected
    auditor_relations.length.must_equal 2
    auditor_relations.uniq.length.must_equal 2
    # Both relations resolve to the same ticket key, yet the relation keys
    # differ, proving the ticket key alone would have collapsed them.
    auditor_relations.map(&:first).uniq.must_equal ["T-100"]
    auditor_relations.map(&:last).sort.must_equal [11, 12]

    # A non-auditor still only sees the generally visible one of the pair.
    per_instance_relations(@handler, roots).must_equal [["T-100", 11]]
    batch_relations(@handler, @approved_roots).must_equal [["T-100", 11]]
  end

  it "does not mix one page's roots into the next page on either path" do
    # Add more approved tickets so there is a genuine second page.  Page size
    # is two roots; page one is T-100/T-200, page two is T-400/T-500.
    @db[:tickets].multi_insert([
      { :id => 4, :key => "T-400", :status => "approved", :assignee_id => 7 },
      { :id => 5, :key => "T-500", :status => "approved", :assignee_id => 7 }
    ])
    @db[:ticket_grants].multi_insert([
      { :id => 14, :ticket_id => 4, :staff_id => 7, :internal_audit_only => false },
      { :id => 15, :ticket_id => 5, :staff_id => 7, :internal_audit_only => false }
    ])
    @ticket_key_by_id = @ticket.order(:id).all.to_h { |ticket| [ticket.id, ticket.key] }

    page_size = 2
    page_one = @approved_roots.limit(page_size, 0)
    page_two = @approved_roots.limit(page_size, page_size)

    page_one_roots = page_one.all
    page_two_roots = page_two.all

    page_one_root_keys = page_one_roots.map(&:key)
    page_two_root_keys = page_two_roots.map(&:key)
    page_one_root_keys.must_equal %w[T-100 T-200]
    page_two_root_keys.must_equal %w[T-400 T-500]

    # Relations reachable from each page, through both paths.
    page_one_instance = per_instance_relations(@auditor, page_one_roots)
    page_one_batch = batch_relations(@auditor, page_one)
    page_two_instance = per_instance_relations(@auditor, page_two_roots)
    page_two_batch = batch_relations(@auditor, page_two)

    page_one_expected = [["T-100", 11], ["T-200", 12]]
    page_two_expected = [["T-400", 14], ["T-500", 15]]

    # Per-instance and batch paths agree per page.
    page_one_instance.must_equal page_one_expected
    page_one_batch.must_equal page_one_expected
    page_two_instance.must_equal page_two_expected
    page_two_batch.must_equal page_two_expected

    # No leakage across pages in either direction.
    (page_one_batch & page_two_batch).must_equal []
    (page_one_instance & page_two_instance).must_equal []
    page_one_batch.wont_include page_two_batch.first
    page_two_batch.wont_include page_one_batch.first

    # The draft ticket's grant is never reachable through an approved page.
    all_batch = page_one_batch + page_two_batch
    all_batch.wont_include ["T-300", 13]

    # Batch path stays a single query for the page instead of one per root.
    @db.reset_query_count
    batch_relations(@auditor, page_one)
    @db.query_count.must_equal 1

    @db.reset_query_count
    batch_relations(@auditor, page_two)
    @db.query_count.must_equal 1
  end
end
