# frozen_string_literal: true

require 'fileutils'

require_relative 'test_helper'

class PermissionRestoreTest < Minitest::Test
  ENTRIES = [
    { name: 'bin/', kind: :dir, mode: 0o755 },
    { name: 'bin/tool.sh', kind: :file, mode: 0o755, content: "#!/bin/sh\necho tool\n" },
    { name: 'bin/hook.sh', kind: :file, mode: 0o755, content: "#!/bin/sh\necho hook\n" },
    { name: 'conf/', kind: :dir, mode: 0o750 },
    { name: 'conf/app.conf', kind: :file, mode: 0o640, content: "app=offline\n" },
    { name: 'conf/notes.txt', kind: :file, mode: 0o640, content: 'notes' },
    { name: 'data/ledger.db', kind: :file, mode: 0o600, content: 'ledger' },
    { name: 'secrets/key.pem', kind: :file, mode: 0o600, content: 'PRIVATE KEY' }
  ].freeze

  def setup
    @old_umask = File.umask(0o022)
    @tmp       = Dir.mktmpdir('permission-restore-test')
    @zip_path  = File.join(@tmp, 'backup.zip')
    @dest      = File.join(@tmp, 'restore')
    build_archive
  end

  def teardown
    File.umask(@old_umask)
    FileUtils.rm_rf(@tmp)
  end

  def test_approval_decider_matches_exact_paths_and_boundary_prefixes
    decider = Zip::PermissionRestore.approval_decider(
      approved_paths: ['conf/app.conf'],
      approved_prefixes: ['bin/']
    )

    assert_equal :restore, decide(decider, 'bin/').action
    assert_equal :restore, decide(decider, 'bin/tool.sh').action
    assert_equal :restore, decide(decider, 'conf/app.conf').action
    assert_equal :keep,    decide(decider, 'bin-evil/tool.sh').action
    assert_equal :keep,    decide(decider, 'conf/notes.txt').action
    assert_equal :keep,    decide(decider, 'secrets/key.pem').action
  end

  def test_decision_coercion_normalises_raw_results
    assert_equal :restore,     Zip::PermissionRestore::Decision.coerce(:restore).action
    assert_equal :restore,     Zip::PermissionRestore::Decision.coerce(true).action
    assert_equal :keep,        Zip::PermissionRestore::Decision.coerce(:keep).action
    assert_equal :keep,        Zip::PermissionRestore::Decision.coerce(false).action
    assert_equal :unconfirmed, Zip::PermissionRestore::Decision.coerce(nil).action
    assert_equal :unconfirmed, Zip::PermissionRestore::Decision.coerce(:unknown).action
    assert_equal 'because',    Zip::PermissionRestore::Decision.coerce(
      Zip::PermissionRestore::Decision.keep('because')
    ).reason
  end

  def test_approved_entries_restore_archive_modes_and_register_verified_records
    restore = Zip::PermissionRestore.new(decider: approval_policy)

    Zip::File.open(@zip_path) do |zip|
      zip.extract_all(@dest, permission_restore: restore)
    end

    assert_mode 0o755, 'bin'
    assert_mode 0o755, 'bin/tool.sh'
    assert_mode 0o755, 'bin/hook.sh'
    assert_mode 0o755, 'conf' # directory entry was not approved: written mode kept
    assert_mode 0o640, 'conf/app.conf'
    assert_mode 0o644, 'conf/notes.txt'
    assert_mode 0o644, 'data/ledger.db'
    assert_mode 0o644, 'secrets/key.pem'

    by_name = restore.records.to_h { |record| [record.name, record] }

    assert_equal 8, restore.records.size
    assert_equal %w[bin/ bin/tool.sh bin/hook.sh conf/app.conf],
                 restore.verified_records.map(&:name)

    tool = by_name['bin/tool.sh']
    assert_equal :restored, tool.status
    assert_equal :restore,  tool.decision
    assert tool.verified
    assert_equal 0o755,     tool.archive_mode
    assert_equal 0o644,     tool.before_mode
    assert_equal 0o755,     tool.actual_mode
    assert tool.changed

    app_conf = by_name['conf/app.conf']
    assert_equal :restored, app_conf.status
    assert_equal 0o640,     app_conf.actual_mode
    assert app_conf.changed

    conf_dir = by_name['conf/']
    assert_equal :kept, conf_dir.status
    assert_equal 0o750, conf_dir.archive_mode
    assert_equal 0o755, conf_dir.actual_mode
    refute conf_dir.verified

    notes = by_name['conf/notes.txt']
    assert_equal :kept, notes.status
    assert_equal 0o640, notes.archive_mode
    assert_equal 0o644, notes.actual_mode

    assert restore.completed_without_failures?
    assert_equal 'tool', File.read(File.join(@dest, 'bin/tool.sh'))[/echo (\w+)/, 1]
    assert_equal "app=offline\n", File.read(File.join(@dest, 'conf/app.conf'))
  end

  def test_unconfirmed_decision_preserves_written_mode
    decider = lambda do |context|
      if context.name == 'secrets/key.pem'
        nil
      elsif context.name.start_with?('bin/')
        Zip::PermissionRestore::Decision.restore('approved')
      else
        Zip::PermissionRestore::Decision.keep('not approved')
      end
    end
    restore = Zip::PermissionRestore.new(decider: decider)

    Zip::File.open(@zip_path) { |zip| zip.extract_all(@dest, permission_restore: restore) }

    key_record = restore.records.find { |record| record.name == 'secrets/key.pem' }
    assert_equal :unconfirmed, key_record.decision
    assert_equal :unconfirmed, key_record.status
    refute key_record.verified
    assert_equal 0o600, key_record.archive_mode
    assert_equal 0o644, key_record.actual_mode
    assert_mode 0o644, 'secrets/key.pem'
    assert_equal 'PRIVATE KEY', File.read(File.join(@dest, 'secrets/key.pem'))
  end

  def test_decider_failure_is_recorded_and_batch_continues
    decider = lambda do |context|
      raise 'approval service unavailable' if context.name == 'conf/app.conf'

      Zip::PermissionRestore::Decision.restore('approved')
    end
    restore = Zip::PermissionRestore.new(decider: decider)

    Zip::File.open(@zip_path) { |zip| zip.extract_all(@dest, permission_restore: restore) }

    assert_equal 8, restore.records.size
    failed = restore.failed_records
    assert_equal ['conf/app.conf'], failed.map(&:name)
    assert_match(/RuntimeError: approval service unavailable/, failed.first.error)
    refute failed.first.verified
    assert_mode 0o644, 'conf/app.conf' # write succeeded; no chmod happened
    assert_equal "app=offline\n", File.read(File.join(@dest, 'conf/app.conf'))
    assert_equal %w[bin/ conf/ bin/tool.sh bin/hook.sh conf/notes.txt data/ledger.db secrets/key.pem],
                 restore.records.reject(&:failed?).map(&:name)
    refute restore.completed_without_failures?
  end

  def test_applier_failure_is_recorded_as_failed_and_mode_is_left_unchanged
    faulty_applier = lambda do |path, mode|
      raise Errno::EPERM, "injected chmod failure: #{path}" if File.basename(path) == 'hook.sh'

      File.chmod(mode, path)
    end
    restore = Zip::PermissionRestore.new(
      decider: ->(_context) { Zip::PermissionRestore::Decision.restore('approved') },
      applier: faulty_applier
    )

    Zip::File.open(@zip_path) { |zip| zip.extract_all(@dest, permission_restore: restore) }

    hook = restore.records.find { |record| record.name == 'bin/hook.sh' }
    assert_equal :restore, hook.decision
    assert_equal :failed, hook.status
    assert_match(/Errno::EPERM/, hook.error)
    refute hook.verified
    assert_equal 0o755, hook.requested_mode
    assert_equal 0o644, hook.actual_mode
    assert_mode 0o644, 'bin/hook.sh'
    assert_includes File.read(File.join(@dest, 'bin/hook.sh')), 'echo hook'

    tool = restore.records.find { |record| record.name == 'bin/tool.sh' }
    assert_equal :restored, tool.status
    assert_mode 0o755, 'bin/tool.sh'
    assert_equal 1, restore.failed_records.size
  end

  def test_verification_mismatch_is_not_registered_as_verified
    wrong_mode_applier = lambda do |path, mode|
      if path.end_with?(File.join('bin', 'tool.sh'))
        File.chmod(0o600, path)
      else
        File.chmod(mode, path)
      end
    end
    restore = Zip::PermissionRestore.new(
      decider: ->(_context) { Zip::PermissionRestore::Decision.restore },
      applier: wrong_mode_applier
    )

    Zip::File.open(@zip_path) { |zip| zip.extract_all(@dest, permission_restore: restore) }

    tool = restore.records.find { |record| record.name == 'bin/tool.sh' }
    assert_equal :failed, tool.status
    assert_match(/permission verification mismatch/, tool.error)
    refute tool.verified
    assert_equal 0o600, tool.actual_mode
    refute restore.verified_records.map(&:name).include?('bin/tool.sh')
  end

  def test_raise_on_error_reraises_after_recording
    restore = Zip::PermissionRestore.new(
      decider: ->(_context) { raise 'boom' },
      raise_on_error: true
    )

    error = assert_raises(RuntimeError) do
      Zip::File.open(@zip_path) { |zip| zip.extract_all(@dest, permission_restore: restore) }
    end
    assert_equal 'boom', error.message
    assert_equal 1, restore.records.size
    assert_equal :failed, restore.records.first.status
  end

  def test_extract_single_entry_accepts_permission_restore
    FileUtils.mkdir_p(@dest)
    restore = Zip::PermissionRestore.new(decider: approval_policy)

    Zip::File.open(@zip_path) do |zip|
      zip.extract('bin/tool.sh', 'tool.sh', destination_directory: @dest,
                                             permission_restore: restore)
    end

    assert_mode 0o755, 'tool.sh'
    assert_equal ['bin/tool.sh'], restore.records.map(&:name)
    assert_equal :restored, restore.records.first.status
  end

  def test_file_level_permission_restore_is_used_by_extract_all
    restore = Zip::PermissionRestore.new(decider: approval_policy)

    Zip::File.open(@zip_path, permission_restore: restore) do |zip|
      zip.extract_all(@dest)
    end

    assert_mode 0o755, 'bin/tool.sh'
    assert_mode 0o640, 'conf/app.conf'
    assert_equal 4, restore.verified_records.size
  end

  def test_bare_callable_decision_is_wrapped
    Zip::File.open(@zip_path) do |zip|
      zip.extract_all(@dest, permission_restore: ->(context) {
        context.name.start_with?('bin/') ? :restore : :keep
      })
    end

    assert_mode 0o755, 'bin/tool.sh'
    assert_mode 0o644, 'conf/app.conf' # exact-path approval is not part of this policy
  end

  def test_invalid_permission_restore_is_rejected
    assert_raises(ArgumentError) do
      Zip::PermissionRestore.new(decider: 'not a callable')
    end

    Zip::File.open(@zip_path) do |zip|
      assert_raises(ArgumentError) do
        zip.extract_all(@dest, permission_restore: Object.new)
      end
    end
  end

  def test_decision_is_made_after_write_has_completed
    contents_seen_during_decision = {}
    decider = lambda do |context|
      if context.name == 'bin/tool.sh'
        contents_seen_during_decision[context.name] = File.binread(context.path)
      end
      Zip::PermissionRestore::Decision.restore
    end
    restore = Zip::PermissionRestore.new(decider: decider)

    Zip::File.open(@zip_path) { |zip| zip.extract_all(@dest, permission_restore: restore) }

    assert_equal "#!/bin/sh\necho tool\n", contents_seen_during_decision['bin/tool.sh']
  end

  private

  def build_archive
    stage = File.join(@tmp, 'stage')
    FileUtils.mkdir_p(stage)
    ENTRIES.each do |entry|
      source = File.join(stage, entry[:name].delete_suffix('/'))
      if entry[:kind] == :dir
        FileUtils.mkdir_p(source)
      else
        FileUtils.mkdir_p(File.dirname(source))
        File.write(source, entry[:content])
      end
      File.chmod(entry[:mode], source)
    end

    Zip::File.open(@zip_path, create: true) do |zip|
      ENTRIES.each do |entry|
        source = File.join(stage, entry[:name].delete_suffix('/'))
        zip.add(entry[:name], source)
      end
    end
  end

  def approval_policy
    Zip::PermissionRestore.approval_decider(
      approved_paths: ['conf/app.conf'],
      approved_prefixes: ['bin/']
    )
  end

  def decide(decider, name)
    context = Zip::PermissionRestore::Context.new(
      entry: nil, name: name, path: "/tmp/#{name}", ftype: :file,
      archive_mode: 0o644, current_mode: 0o644
    )
    decider.call(context)
  end

  def assert_mode(expected, relative_path)
    actual = File.stat(File.join(@dest, relative_path)).mode & 0o7777
    assert_equal expected, actual,
                 "expected #{relative_path} mode #{format('%04o', expected)}, " \
                 "got #{format('%04o', actual)}"
  end
end
