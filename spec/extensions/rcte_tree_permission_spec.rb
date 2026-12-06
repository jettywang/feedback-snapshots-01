# frozen_string_literal: true
require_relative "spec_helper"
require_relative "fiddle_sqlite_helper"
require "sequel/plugins/rcte_tree"

# Acceptance test for an organization tree where the permission to display a
# group and the permission to recurse through its parent edge are distinct.
#
# A group row can be readable (displayed as a direct child) while its edge
# back to its parent is display-only, meaning the query may show the group but
# must not use that edge to discover deeper groups.
#
# The same tree is read through two paths: a single root's lazy association,
# and eager preloading of two roots in one batch.  Expected roots, paths, and
# denied edges are listed by hand below, with same-named groups distinguished
# by their real primary keys.
describe "rcte_tree edge permission acceptance" do
  before do
    @db = Sequel.fiddle_sqlite
    @db.extend_datasets{def supports_cte?(*) true end}

    # Count real round trips so the batch path can be checked against the
    # per-root path without stubbing any result set.
    @db.reset_query_count

    @db.create_table!(:org_groups) do
      primary_key :id
      String :name, :null => false
      Integer :parent_id
      String :kind, :null => false
      TrueClass :readable, :null => false
      TrueClass :edge_recursive
    end

    # Two branches under the duty root (1, "Ops"):
    #
    #   Ops(1)
    #   |- Platform(2) -> DB(3) -> Cache(4) [edge display-only] -> Cache(5)
    #   |- Security(6) [edge display-only] -> Audit(7)
    #   |- SRE(8) -> Linux(9) -> Secret(10) [unreadable]
    #               -> Cache(11) [approved, same name as Cache(4)]
    #
    # Cache(4) and Security(6) are readable, so they show up as children.  It
    # is their own parent edge that is display-only, so Cache(5) and Audit(7)
    # below them must never be reached.  Platform and SRE branches keep their
    # approved recursive edges through multiple levels.
    @db[:org_groups].multi_insert([
      { :id => 1, :name => "Ops",      :parent_id => nil, :kind => "root",  :readable => true,  :edge_recursive => nil   },
      { :id => 2, :name => "Platform", :parent_id => 1,   :kind => "group", :readable => true,  :edge_recursive => true  },
      { :id => 3, :name => "DB",       :parent_id => 2,   :kind => "group", :readable => true,  :edge_recursive => true  },
      { :id => 4, :name => "Cache",    :parent_id => 3,   :kind => "group", :readable => true,  :edge_recursive => false },
      { :id => 5, :name => "Cache",    :parent_id => 4,   :kind => "group", :readable => true,  :edge_recursive => true  },
      { :id => 6, :name => "Security", :parent_id => 1,   :kind => "group", :readable => true,  :edge_recursive => false },
      { :id => 7, :name => "Audit",    :parent_id => 6,   :kind => "group", :readable => true,  :edge_recursive => true  },
      { :id => 8, :name => "SRE",      :parent_id => 1,   :kind => "group", :readable => true,  :edge_recursive => true  },
      { :id => 9, :name => "Linux",    :parent_id => 8,   :kind => "group", :readable => true,  :edge_recursive => true  },
      { :id => 10, :name => "Secret",  :parent_id => 9,   :kind => "group", :readable => false, :edge_recursive => true  },
      { :id => 11, :name => "Cache",   :parent_id => 8,   :kind => "group", :readable => true,  :edge_recursive => true  }
    ])

    @org = Class.new(Sequel::Model(@db[:org_groups]))
    @org.class_eval do
      def self.name; "OrgGroup"; end
      plugin :rcte_tree,
        :conditions => {:readable => true},
        :recursive_conditions => {:edge_recursive => true}
    end
  end

  # Keys are the real group identities.  Names are deliberately duplicated
  # for Cache so an assertion keyed only on name would collapse two groups.
  def key(group)
    group.id
  end

  def names(groups)
    groups.map{|g| [g.id, g.name]}
  end

  it "keeps the display-only branches visible but stops recursion below them" do
    # Hand-listed expected result for one root, Ops(1).  Both display-only
    # groups are present at their direct level.  Neither Cache(5) nor Audit(7)
    # appears despite being individually readable, because their only route
    # runs through a display-only edge.  The Platform and SRE branches recurse
    # to their approved depths.
    expected_from_ops = [[2, "Platform"], [6, "Security"], [8, "SRE"], [3, "DB"], [11, "Cache"], [9, "Linux"], [4, "Cache"]]

    os = @org[1].descendants
    names(os).must_equal expected_from_ops
    # Two reachable groups named Cache resolve by real key, not by label:
    # Cache(11) under the approved SRE branch and Cache(4) under Platform.
    cache_ids = os.select{|g| g.name == "Cache"}.map(&:id).sort
    cache_ids.must_equal [4, 11]
    cache_ids.uniq.length.must_equal 2
    # Cache(5), below the display-only Cache(4) edge, is still denied.
    os.map(&:id).wont_include 5

    # Direct children reflect the same edge policy: display-only groups are
    # children, but their children do not appear under the root's tree.
    @org[1].children.map(&:id).sort.must_equal [2, 6, 8]
  end

  it "preloads two roots in one batch from the same tree" do
    # Two roots: Ops(1) and SRE(8).  Ops yields its approved and display-only
    # direct branches; SRE yields its own subtree.  Linux(9) is a descendant
    # of both roots via the approved SRE branch.  Cache(4) is display-only,
    # so it appears as DB(3)'s child but its own child Cache(5) does not
    # occur in either root's descendant list.
    expected_by_root = {
      1 => [[2, "Platform"], [6, "Security"], [8, "SRE"], [3, "DB"], [11, "Cache"], [9, "Linux"], [4, "Cache"]],
      8 => [[9, "Linux"], [11, "Cache"]]
    }

    roots = @org.where(:id => [1, 8]).order(:id).eager(:descendants).all
    roots.map(&:id).must_equal [1, 8]

    roots.each do |root|
      expected = expected_by_root.fetch(root.id)
      names(root.descendants).must_equal expected

      # The preloaded children association must reflect the same policy.
      # Root(1) has the direct children Platform, Security, SRE only; the
      # readable but display-only Cache(4) is below Platform and is the child
      # of DB(3), not of Ops.  Root(8) only has Linux(9).
      expected_children =
        if root.id == 1
          [[2, "Platform"], [6, "Security"], [8, "SRE"]]
        else
          [[9, "Linux"], [11, "Cache"]]
        end
      names(root.associations[:children]).must_equal expected_children
    end

    # Cache(5) and Audit(7) are readable but unreachable from either root
    # because their only intermediate edge is display-only.  Secret(10) is
    # unreadable, so it never enters the result.
    all_descendants = roots.flat_map{|r| r.descendants}
    all_descendants.map(&:id).wont_include 5
    all_descendants.map(&:id).wont_include 7
    all_descendants.map(&:id).wont_include 10
    # The same-named reachable groups stay distinct in the batch result too.
    # Cache(11) is reachable from both roots, so it legitimately appears once
    # per root's descendant list; within each root's list it is unique.
    roots.each do |root|
      expected_cache_ids = root.id == 1 ? [4, 11] : [11]
      root_cache_ids = root.descendants.select{|g| g.name == "Cache"}.map(&:id).sort
      root_cache_ids.must_equal expected_cache_ids
      root_cache_ids.uniq.length.must_equal expected_cache_ids.length
    end
  end

  it "returns identical results from lazy and eager paths for the same tree" do
    @db.reset_query_count
    lazy_root_1 = @org[1].descendants
    lazy_root_8 = @org[8].descendants
    # Each single-root load is a primary-key lookup plus its own recursive
    # CTE, so two roots cost two lookups and two CTE queries.
    lazy_queries = @db.query_count
    lazy_queries.must_equal 4

    @db.reset_query_count
    eager_roots = @org.where(:id => [1, 8]).order(:id).eager(:descendants).all
    eager_root_1 = eager_roots.find{|r| r.id == 1}.descendants
    eager_root_8 = eager_roots.find{|r| r.id == 8}.descendants
    eager_queries = @db.query_count

    # The batch preload covers both roots with one root query and one CTE
    # query, rather than one CTE per root.
    eager_queries.must_equal 2
    eager_queries.must_be :<, lazy_queries

    names(lazy_root_1).must_equal names(eager_root_1)
    names(lazy_root_8).must_equal names(eager_root_8)
    lazy_root_1.select{|g| g.name == "Cache"}.map(&:id).sort.must_equal [4, 11]
    eager_root_1.select{|g| g.name == "Cache"}.map(&:id).sort.must_equal [4, 11]
    key(lazy_root_1.first).must_equal 2
    key(eager_root_1.first).must_equal 2
  end

  it "keeps a readable group visible when its one intermediate edge is display-only" do
    # Linux(9) is readable.  Its only parent edge is Linux(9) -> SRE(8), and
    # SRE's own parent edge is approved.  Audit(7) is readable, but its only
    # intermediate edge is Security(6) -> Ops(1), which is display-only.
    # Filtering only on the node's readable flag would wrongly include it;
    # the edge policy must exclude it.
    forbidden = @org[7]
    forbidden.readable.must_equal 1

    all_from_ops = @org[1].descendants
    all_from_ops.map(&:id).wont_include 7

    # The same lookup through the approved Security path *does* show Audit:
    # Security's node is the row owning the blocked edge, while Audit's own
    # edge is approved.
    names(@org[6].descendants).must_equal [[7, "Audit"]]

    # Conversely, a genuinely approved two-level path still returns both the
    # intermediate and the deeper group.
    approved = @org[1].descendants.select{|g| [3, 9].include?(g.id)}.map(&:id).sort
    approved.must_equal [3, 9]
  end

  it "applies the same edge policy to both root batches' ancestors" do
    # Audit(7) starts below the display-only Security(6) edge.  Security is
    # readable and appears as the direct parent, but its edge to Ops is
    # display-only, so ancestry stops at Security rather than climbing to Ops.
    expected_audit_ancestors = [[6, "Security"]]
    expected_linux_ancestors = [[8, "SRE"], [1, "Ops"]]

    roots = @org.where(:id => [7, 9]).order(:id).eager(:ancestors).all
    roots.map(&:id).must_equal [7, 9]

    roots.each do |root|
      expected = root.id == 7 ? expected_audit_ancestors : expected_linux_ancestors
      names(root.ancestors).must_equal expected
    end

    # The lazy single-root path gives the same ancestors as the batch path.
    names(@org[7].ancestors).must_equal expected_audit_ancestors
    names(@org[9].ancestors).must_equal expected_linux_ancestors
  end
end
