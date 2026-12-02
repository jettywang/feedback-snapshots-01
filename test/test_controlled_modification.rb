# frozen_string_literal: true

require_relative "helpers"
require "digest"
require "tmpdir"

class ControlledModificationTest < Minitest::Test
  include Helpers

  # The two repository fat-slice pairs and a migration name that is present in
  # every slice of the chosen fixture.
  PAIR_MIGRATIONS = {
    %i[i386 x86_64] => {
      :fixture => "libextrahello.dylib",
      :old => "libfathello.dylib",
      :new => "@rpath/approved/libfathello.dylib",
      :single_arch => :x86_64,
    },
    %i[i386 ppc] => {
      :fixture => "libextrahello.dylib",
      :old => "fat-i386-ppc/libhello.dylib",
      :new => "@rpath/approved/libhello.dylib",
      :single_arch => :ppc,
    },
  }.freeze

  def sha256(path)
    Digest::SHA256.file(path).hexdigest
  end

  def copy_fixture(arch_pair, name, dir)
    source = fixture(arch_pair, name)
    destination = File.join(dir, File.basename(name))
    FileUtils.cp(source, destination)
    File.chmod(File.stat(source).mode & 0o7777, destination)
    [source, destination]
  end

  def test_all_slices_commit_for_both_repository_slice_pairs
    PAIR_MIGRATIONS.each do |arch_pair, spec|
      Dir.mktmpdir do |dir|
        source, work = copy_fixture(arch_pair, spec[:fixture], dir)
        repo_sha = sha256(source)

        result = MachO::ControlledModification.migrate_install_name(
          work, spec[:old], spec[:new], :archs => :all
        )

        assert result.committed?, result.summary
        assert_equal arch_pair, result.landed_archs
        assert_equal :all, result.scope
        assert result.output_valid?
        assert_equal arch_pair.size, result.outcomes.size
        assert result.outcomes.all?(&:updated?)
        assert_equal [File.basename(spec[:fixture])], Dir.children(dir)

        modified = MachO::FatFile.new(work)
        modified.machos.each do |slice|
          assert_includes slice.linked_dylibs, spec[:new]
          refute_includes slice.linked_dylibs, spec[:old]
        end

        # The repository fixture itself is never written.
        assert_equal repo_sha, sha256(source)
      end
    end
  end

  def test_single_architecture_approval_lands_only_approved_slice
    PAIR_MIGRATIONS.each do |arch_pair, spec|
      Dir.mktmpdir do |dir|
        source, work = copy_fixture(arch_pair, spec[:fixture], dir)
        repo_sha = sha256(source)
        original = MachO::FatFile.new(source)
        other_arch = (arch_pair - [spec[:single_arch]]).first

        result = MachO::ControlledModification.migrate_install_name(
          work, spec[:old], spec[:new], :archs => spec[:single_arch]
        )

        assert result.committed?, result.summary
        assert_equal [spec[:single_arch]], result.landed_archs
        assert_equal [other_arch], result.skipped_outcomes.map(&:cputype)
        assert_empty result.failed_candidates

        modified = MachO::FatFile.new(work)
        target = modified.extract(spec[:single_arch])
        untouched = modified.extract(other_arch)

        assert_includes target.linked_dylibs, spec[:new]
        refute_includes target.linked_dylibs, spec[:old]

        assert_includes untouched.linked_dylibs, spec[:old]
        refute_includes untouched.linked_dylibs, spec[:new]

        # The non-approved slice is byte-identical to the repository fixture.
        assert_equal original.extract(other_arch).serialize, untouched.serialize
        refute_equal original.extract(spec[:single_arch]).serialize, target.serialize

        assert_equal repo_sha, sha256(source)
      end
    end
  end

  def test_archs_array_approves_only_listed_classes
    spec = PAIR_MIGRATIONS[%i[i386 ppc]]

    Dir.mktmpdir do |dir|
      _source, work = copy_fixture(%i[i386 ppc], spec[:fixture], dir)

      result = MachO::ControlledModification.migrate_install_name(
        work, spec[:old], spec[:new], :archs => [:i386]
      )

      assert result.committed?, result.summary
      assert_equal [:i386], result.landed_archs

      modified = MachO::FatFile.new(work)
      assert_includes modified.extract(:i386).linked_dylibs, spec[:new]
      refute_includes modified.extract(:ppc).linked_dylibs, spec[:new]
    end
  end

  def test_midway_failure_reviews_candidates_and_keeps_artifact_intact
    arch_pair = %i[i386 x86_64]
    fixture_name = "libinconsistent.dylib"
    old_name = "x86_64/libhello.dylib"
    new_name = "@rpath/approved/libhello.dylib"

    source = fixture(arch_pair, fixture_name)
    repo_sha = sha256(source)

    Dir.mktmpdir do |dir|
      _source, work = copy_fixture(arch_pair, fixture_name, dir)
      work_sha = sha256(work)

      result = MachO::ControlledModification.migrate_install_name(
        work, old_name, new_name, :archs => :all
      )

      # Declaring "update all" hits a slice that cannot perform the migration.
      refute result.committed?
      assert_equal :slice_failures, result.commit_reason
      assert_equal [], result.landed_archs
      assert result.source_unchanged?
      assert_equal work_sha, sha256(work)
      assert_equal [fixture_name], Dir.children(dir)

      failed = result.failed_candidates
      assert_equal 1, failed.size
      candidate = failed.first
      assert_equal 0, candidate.index
      assert_equal :i386, candidate.cputype
      assert_equal MachO::DylibUnknownError, candidate.error_class

      # The feasible slice was evaluated as a candidate but is not published.
      assert_equal [:x86_64], result.updated_outcomes.map(&:cputype)

      # The on-disk artifact is still the original, valid universal binary.
      still = MachO::FatFile.new(work)
      assert_includes still.extract(:x86_64).linked_dylibs, old_name
      refute_includes still.extract(:x86_64).linked_dylibs, new_name

      assert_raises(MachO::DylibUnknownError) { result.raise_if_failed! }

      # Reviewing the candidates, the caller narrows approval to the feasible
      # class and gets a confirmable single-slice landing boundary.
      recovery = MachO::ControlledModification.migrate_install_name(
        work, old_name, new_name, :archs => :x86_64
      )

      assert recovery.committed?, recovery.summary
      assert_equal [:x86_64], recovery.landed_archs

      reloaded = MachO::FatFile.new(work)
      assert_includes reloaded.extract(:x86_64).linked_dylibs, new_name
      refute_includes reloaded.extract(:i386).linked_dylibs, new_name
      assert_includes reloaded.extract(:i386).linked_dylibs, "/usr/lib/libSystem.B.dylib"
    end

    assert_equal repo_sha, sha256(source)
  end

  def test_header_pad_exhaustion_blocks_the_commit_boundary
    arch_pair = %i[i386 ppc]
    spec = PAIR_MIGRATIONS[arch_pair]

    Dir.mktmpdir do |dir|
      _source, work = copy_fixture(arch_pair, spec[:fixture], dir)
      work_sha = sha256(work)
      oversized = "@rpath/" + "A" * 5000 + ".dylib"

      result = MachO::ControlledModification.migrate_install_name(
        work, spec[:old], oversized, :archs => :all
      )

      refute result.committed?
      assert_equal :slice_failures, result.commit_reason
      assert result.failed_candidates.size >= 1
      assert result.failed_candidates.all? { |candidate| candidate.error_class == MachO::HeaderPadError }
      assert_equal work_sha, sha256(work)
      assert result.source_unchanged?

      # The untouched artifact still parses and is usable.
      assert_respond_to MachO::FatFile.new(work), :machos
    end
  end

  def test_unmatched_but_valid_scope_is_a_noop_without_publish
    spec = PAIR_MIGRATIONS[%i[i386 x86_64]]

    Dir.mktmpdir do |dir|
      _source, work = copy_fixture(%i[i386 x86_64], spec[:fixture], dir)

      result = MachO::ControlledModification.migrate_install_name(
        work, spec[:old], spec[:new], :archs => :arm64
      )

      refute result.committed?
      assert_equal :no_in_scope_slices, result.commit_reason
      assert_equal %i[i386 x86_64], result.skipped_outcomes.map(&:cputype)
      assert result.source_unchanged?
      assert_equal [File.basename(spec[:fixture])], Dir.children(dir)
    end
  end

  def test_invalid_scope_and_arguments_raise
    Dir.mktmpdir do |dir|
      _source, work = copy_fixture(%i[i386 x86_64], "libhello.dylib", dir)

      assert_raises ArgumentError do
        MachO::ControlledModification.migrate_install_name(work, "libfathello.dylib", "x", :archs => :not_an_arch)
      end

      assert_raises ArgumentError do
        MachO::ControlledModification.migrate_install_name(work, "libfathello.dylib", "x", :archs => "x86_64")
      end

      assert_raises ArgumentError do
        MachO::ControlledModification.migrate_install_name(work, 123, "x")
      end

      assert_raises ArgumentError do
        MachO::ControlledModification.run(work)
      end

      # Invalid scope must not leave staging files behind.
      assert_equal ["libhello.dylib"], Dir.children(dir)
    end
  end

  def test_destination_option_publishes_elsewhere_and_keeps_source
    spec = PAIR_MIGRATIONS[%i[i386 x86_64]]

    Dir.mktmpdir do |dir|
      _source, work = copy_fixture(%i[i386 x86_64], spec[:fixture], dir)
      published = File.join(dir, "published", "libfatrelocated.dylib")
      FileUtils.mkdir_p(File.dirname(published))
      source_sha = sha256(work)

      result = MachO::ControlledModification.migrate_install_name(
        work, spec[:old], spec[:new], :destination => published
      )

      assert result.committed?, result.summary
      assert_equal published, result.output_path
      assert File.file?(published)
      assert result.source_unchanged?
      assert_equal source_sha, sha256(work)

      published_file = MachO::FatFile.new(published)
      assert_equal %i[i386 x86_64], published_file.machos.map(&:cputype)
      published_file.machos.each do |slice|
        assert_includes slice.linked_dylibs, spec[:new]
      end
    end
  end

  def test_tools_and_module_entry_points_and_generic_run
    spec = PAIR_MIGRATIONS[%i[i386 x86_64]]

    Dir.mktmpdir do |dir|
      _source, tools_work = copy_fixture(%i[i386 x86_64], spec[:fixture], dir)
      tools_result = MachO::Tools.controlled_change_install_name(
        tools_work, spec[:old], spec[:new], :archs => :all
      )
      assert tools_result.committed?
      assert_equal %i[i386 x86_64], tools_result.landed_archs

      _source, module_work = copy_fixture(%i[i386 x86_64], spec[:fixture], dir)
      module_result = MachO.controlled_change_install_name(
        module_work, spec[:old], spec[:new], :archs => :x86_64
      )
      assert module_result.committed?
      assert_equal [:x86_64], module_result.landed_archs
    end

    Dir.mktmpdir do |dir|
      source = fixture(%i[i386 x86_64], "libhello.dylib")
      work = File.join(dir, "libhello.dylib")
      FileUtils.cp(source, work)

      result = MachO::Tools.controlled_modify(work, :archs => :all) do |slice|
        slice.change_dylib_id("libapproved.dylib")
      end

      assert result.committed?, result.summary
      assert_equal %i[i386 x86_64], result.landed_archs
      MachO::FatFile.new(work).machos.each do |slice|
        assert_equal "libapproved.dylib", slice.dylib_id
      end
    end
  end

  def test_result_to_h_is_a_complete_boundary_report
    source = fixture(%i[i386 x86_64], "libinconsistent.dylib")

    Dir.mktmpdir do |dir|
      _source, work = copy_fixture(%i[i386 x86_64], "libinconsistent.dylib", dir)

      result = MachO::ControlledModification.migrate_install_name(
        work, "x86_64/libhello.dylib", "@rpath/approved/libhello.dylib"
      )
      report = result.to_h

      assert_equal false, report[:committed]
      assert_equal :slice_failures, report[:commit_reason]
      assert_equal [], report[:landed_archs]
      assert_equal [:x86_64], report[:updated_candidate_archs]
      assert_equal 1, report[:failed_candidates].size
      assert_equal :i386, report[:failed_candidates].first[:cputype]
      assert_equal "MachO::DylibUnknownError", report[:failed_candidates].first[:error_class]
      assert_equal 2, report[:slices].size
      assert_includes result.summary, "not committed"
    end
  end
end
