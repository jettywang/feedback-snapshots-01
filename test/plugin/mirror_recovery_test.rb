# frozen_string_literal: true

require "test_helper"
require "shrine/plugins/mirroring"
require "shrine/plugins/mirror_recovery"
require "digest"
require "fileutils"
require "tmpdir"

# Recording in-memory storage that counts every upload/read and can fail the
# first upload call mid-write after consuming a fixed number of bytes.
class MirrorRecoveryRecordingStorage < Shrine::Storage::Memory
  attr_reader :name, :upload_calls, :uploads, :read_events

  def initialize(name, store = {}, fail_first_write_after: nil)
    super(store)
    @name = name
    @fail_first_write_after = fail_first_write_after
    @upload_calls = 0
    @uploads = []
    @read_events = []
  end

  def upload(io, id, **)
    @upload_calls += 1
    call_number = @upload_calls
    if call_number == 1 && @fail_first_write_after
      partial = io.read(@fail_first_write_after).to_s
      @uploads << {
        call: call_number, id: id, bytes_read: partial.bytesize,
        bytes_committed: 0, failed: true
      }
      raise RuntimeError,
            "SimulatedWriteFailure: #{@name} write to #{id} interrupted after #{partial.bytesize} bytes"
    end

    data = io.read.to_s
    @uploads << {
      call: call_number, id: id, bytes_read: data.bytesize,
      bytes_committed: data.bytesize, failed: false,
      sha256: Digest::SHA256.hexdigest(data)
    }
    store[id] = data
    data
  end

  def open(id, **)
    data = store.fetch(id)
    @read_events << { id: id, bytes: data.bytesize }
    StringIO.new(data)
  rescue KeyError
    raise Shrine::FileNotFound, "file #{id.inspect} not found on storage #{@name}"
  end
end

describe Shrine::Plugins::MirrorRecovery do
  KEY = "feedback-58599/test/photo.bin"
  V1 = ("mirror-recovery-test-version-one-" * 20).b
  V2 = ("mirror-recovery-test-version-two-reused-key-" * 22).b
  FAULT_AT = 32

  def version_of(bytes)
    Shrine::Mirror::Version.of_bytes(bytes)
  end

  def build_shrine(primary:, backup_a:, backup_b:, state_store: nil)
    shrine_class = Class.new(Shrine)
    shrine_class.storages[:primary] = primary
    shrine_class.storages[:backup_a] = backup_a
    shrine_class.storages[:backup_b] = backup_b
    shrine_class.plugin :mirroring, mirror: { primary: %i[backup_a backup_b] }, delete: false
    shrine_class.plugin :mirror_recovery, state_store: state_store || Shrine::Mirror::StateStore.new
    shrine_class
  end

  def run_primary_upload(shrine_class, content, key: KEY)
    shrine_class.new(:primary).upload(StringIO.new(content), location: key)
  end

  describe Shrine::Mirror::Version do
    it "fingerprints content and round-trips through a hash" do
      version = version_of(V1)
      assert_equal Digest::SHA256.hexdigest(V1), version.digest
      assert_equal V1.bytesize, version.size
      assert_equal "sha256:#{version.digest}", version.identity
      assert_equal version, Shrine::Mirror::Version.from_h(version.to_h)
    end
  end

  describe "plugin wiring" do
    it "enqueues a pinned task through the mirroring background block on primary upload" do
      primary = MirrorRecoveryRecordingStorage.new("primary")
      backup_a = MirrorRecoveryRecordingStorage.new("backup_a")
      backup_b = MirrorRecoveryRecordingStorage.new("backup_b")
      shrine_class = build_shrine(primary: primary, backup_a: backup_a, backup_b: backup_b)

      run_primary_upload(shrine_class, V1)

      coordinator = shrine_class.mirror_recovery
      assert_instance_of Shrine::Mirror::Coordinator, coordinator
      assert_equal 1, coordinator.store.size
      task = coordinator.store.tasks.first
      assert_equal :primary, task.source_storage_key
      assert_equal KEY, task.location
      assert_equal version_of(V1), task.source_version
      assert_equal %i[backup_a backup_b], task.mirror_keys
      assert task.targets.values.all? { |target| target.pending? }
      # Enqueue only records state; no mirror bytes have moved yet.
      refute backup_a.exists?(KEY)
      refute backup_b.exists?(KEY)
    end
  end

  describe "first run with one target failing mid-write" do
    before do
      @primary = MirrorRecoveryRecordingStorage.new("primary")
      @backup_a = MirrorRecoveryRecordingStorage.new("backup_a")
      @backup_b = MirrorRecoveryRecordingStorage.new("backup_b", fail_first_write_after: FAULT_AT)
      @shrine = build_shrine(primary: @primary, backup_a: @backup_a, backup_b: @backup_b)
      @coordinator = @shrine.mirror_recovery
      run_primary_upload(@shrine, V1)
      @task = @coordinator.store.tasks.first
      @outcome = @coordinator.run_once.first
    end

    it "returns partial and confirms only the healthy target" do
      assert_equal :partial, @outcome.kind
      assert_equal "open", @task.status
      assert @task.target(:backup_a).succeeded?
      assert_equal 1, @task.target(:backup_a).attempts
      assert_equal version_of(V1), @task.target(:backup_a).receipt.version
      assert @task.target(:backup_b).failed?
      assert_equal 1, @task.target(:backup_b).attempts
      assert_includes @task.target(:backup_b).last_error, "SimulatedWriteFailure"
    end

    it "audits exact bytes read and committed per target" do
      a_upload = @backup_a.uploads.first
      assert_equal V1.bytesize, a_upload[:bytes_read]
      assert_equal V1.bytesize, a_upload[:bytes_committed]
      assert_equal Digest::SHA256.hexdigest(V1), a_upload[:sha256]

      b_upload = @backup_b.uploads.first
      assert_equal FAULT_AT, b_upload[:bytes_read]
      assert_equal 0, b_upload[:bytes_committed]
      assert b_upload[:failed]

      assert_equal V1, @backup_a.store[KEY]
      refute @backup_b.exists?(KEY)
    end
  end

  describe "retry without source change" do
    before do
      @primary = MirrorRecoveryRecordingStorage.new("primary")
      @backup_a = MirrorRecoveryRecordingStorage.new("backup_a")
      @backup_b = MirrorRecoveryRecordingStorage.new("backup_b", fail_first_write_after: FAULT_AT)
      @shrine = build_shrine(primary: @primary, backup_a: @backup_a, backup_b: @backup_b)
      @coordinator = @shrine.mirror_recovery
      run_primary_upload(@shrine, V1)
      @task = @coordinator.store.tasks.first
      @coordinator.run_once
      @retry = @coordinator.run_task(@task.id)
    end

    it "completes the missing target and never re-uploads the confirmed target" do
      assert_equal :complete, @retry.kind
      assert_equal "complete", @task.status

      assert_equal 1, @backup_a.upload_calls
      assert_equal 1, @task.target(:backup_a).attempts
      assert_equal version_of(V1), @task.target(:backup_a).receipt.version

      assert_equal 2, @backup_b.upload_calls
      assert_equal 2, @task.target(:backup_b).attempts
      assert @task.target(:backup_b).succeeded?
      assert_equal version_of(V1), @task.target(:backup_b).receipt.version
      assert_equal V1, @backup_b.store[KEY]

      second_b = @backup_b.uploads.last
      assert_equal false, second_b[:failed]
      assert_equal V1.bytesize, second_b[:bytes_committed]
    end

    it "is idempotent on later sweeps and explicit repeats" do
      assert_empty @coordinator.run_once
      again = @coordinator.run_task(@task.id)
      assert_equal :already_complete, again.kind
      assert_equal 1, @backup_a.upload_calls
      assert_equal 2, @backup_b.upload_calls
    end
  end

  describe "retry after the same source key was reused for a new version" do
    before do
      @primary = MirrorRecoveryRecordingStorage.new("primary")
      @backup_a = MirrorRecoveryRecordingStorage.new("backup_a")
      @backup_b = MirrorRecoveryRecordingStorage.new("backup_b", fail_first_write_after: FAULT_AT)
      @shrine = build_shrine(primary: @primary, backup_a: @backup_a, backup_b: @backup_b)
      @coordinator = @shrine.mirror_recovery
      run_primary_upload(@shrine, V1)
      @task = @coordinator.store.tasks.first
      @coordinator.run_once

      # The source location is reused by a newer version before the old task retries.
      @primary.upload(StringIO.new(V2), KEY)
      @stale = @coordinator.run_task(@task.id)
    end

    it "fences the old task with the pinned and current versions" do
      assert_equal :stale, @stale.kind
      assert @task.stale?
      assert_equal version_of(V2), @stale.current_version
      assert_equal version_of(V2), @task.republish_version
      assert_includes @task.stale_notice, version_of(V2).identity
      assert_includes @task.stale_notice, "Republish the current source version"
      assert_includes @task.stale_notice, version_of(V1).identity
    end

    it "performs no mirror writes during the fenced retry" do
      assert_equal 1, @backup_a.upload_calls
      assert_equal 1, @backup_b.upload_calls
      assert_equal V1, @backup_a.store[KEY]
      refute @backup_b.exists?(KEY)

      assert_equal 1, @task.target(:backup_a).attempts
      assert_equal version_of(V1), @task.target(:backup_a).receipt.version
      assert_equal 1, @task.target(:backup_b).attempts
      assert @task.target(:backup_b).failed?
    end

    it "publishes the current version as a new task and mirrors it to both targets" do
      new_task = @coordinator.enqueue_current(source_storage_key: :primary, location: KEY)
      outcome = @coordinator.run_once.find { |result| result.task.id == new_task.id }

      assert_equal version_of(V2), new_task.source_version
      assert_equal :complete, outcome.kind
      assert new_task.complete?
      assert_equal 1, new_task.target(:backup_a).attempts
      assert_equal 1, new_task.target(:backup_b).attempts
      assert_equal version_of(V2), new_task.target(:backup_a).receipt.version
      assert_equal version_of(V2), new_task.target(:backup_b).receipt.version

      assert_equal V2, @backup_a.store[KEY]
      assert_equal V2, @backup_b.store[KEY]
      assert_equal 2, @backup_a.upload_calls
      assert_equal 2, @backup_b.upload_calls
      assert_equal Digest::SHA256.hexdigest(V2), @backup_b.uploads.last[:sha256]
    end
  end

  describe "when the source location cannot be read" do
    it "blocks the task without mirror writes and remains retryable" do
      primary = MirrorRecoveryRecordingStorage.new("primary")
      backup_a = MirrorRecoveryRecordingStorage.new("backup_a")
      backup_b = MirrorRecoveryRecordingStorage.new("backup_b")
      shrine_class = build_shrine(primary: primary, backup_a: backup_a, backup_b: backup_b)
      coordinator = shrine_class.mirror_recovery
      run_primary_upload(shrine_class, V1)
      task = coordinator.store.tasks.first

      primary.delete(KEY)
      blocked = coordinator.run_task(task.id)
      assert_equal :blocked, blocked.kind
      assert task.open?
      assert_includes task.last_error, "FileNotFound"
      assert_equal 0, backup_a.upload_calls
      assert_equal 0, backup_b.upload_calls

      # The source is restored with the same pinned bytes; the retry completes.
      primary.upload(StringIO.new(V1), KEY)
      recovered = coordinator.run_task(task.id)
      assert_equal :complete, recovered.kind
      assert_equal 1, backup_a.upload_calls
      assert_equal 1, backup_b.upload_calls
      assert_nil task.last_error
    end
  end

  describe "durable JSON state store" do
    it "survives a worker restart and resumes only unconfirmed targets" do
      Dir.mktmpdir("mirror-recovery-") do |directory|
        state_path = File.join(directory, "state.json")
        primary = MirrorRecoveryRecordingStorage.new("primary")
        backup_a = MirrorRecoveryRecordingStorage.new("backup_a")
        backup_b = MirrorRecoveryRecordingStorage.new("backup_b", fail_first_write_after: FAULT_AT)
        store = Shrine::Mirror::JsonStateStore.new(state_path)
        shrine_class = build_shrine(
          primary: primary, backup_a: backup_a, backup_b: backup_b, state_store: store
        )
        coordinator = shrine_class.mirror_recovery
        run_primary_upload(shrine_class, V1)
        task_id = coordinator.store.tasks.first.id
        coordinator.run_once

        assert File.exist?(state_path)
        persisted = JSON.parse(File.read(state_path))
        assert_equal "shrine-mirror-state", persisted["format"]
        assert_equal "open", persisted["tasks"].first["status"]
        assert_equal "succeeded", persisted["tasks"].first["targets"]["backup_a"]["status"]
        assert_equal "failed", persisted["tasks"].first["targets"]["backup_b"]["status"]

        # Simulate a new background process loading the same state file.
        recovered_store = Shrine::Mirror::JsonStateStore.new(state_path)
        recovered_coordinator = Shrine::Mirror::Coordinator.new(shrine_class, recovered_store)
        recovered_task = recovered_store.fetch(task_id)
        assert_equal 1, recovered_task.target(:backup_a).attempts
        assert_equal 1, recovered_task.target(:backup_b).attempts

        outcome = recovered_coordinator.run_task(recovered_task.id)
        assert_equal :complete, outcome.kind
        assert_equal 1, backup_a.upload_calls
        assert_equal 2, backup_b.upload_calls
        assert_equal V1, backup_b.store[KEY]

        reloaded = Shrine::Mirror::StateStore.read_json(state_path).fetch(task_id)
        assert_equal "complete", reloaded.status
        assert_equal "succeeded", reloaded.target(:backup_b).status
      end
    end
  end

  describe "Task serialization" do
    it "round-trips targets, receipts and fence information" do
      version = version_of(V1)
      task = Shrine::Mirror::Task.create(
        source_storage_key: :primary, location: KEY,
        source_version: version, mirror_keys: %i[backup_a backup_b]
      )
      task.target(:backup_a).confirm!(
        Shrine::Mirror::Receipt.new(
          storage_key: :backup_a, location: KEY, version: version, bytes_written: V1.bytesize
        )
      )
      task.target(:backup_b).record_attempt!
      task.target(:backup_b).record_failure!(RuntimeError.new("boom"))
      task.mark_stale!(version_of(V2))

      restored = Shrine::Mirror::Task.from_h(JSON.parse(JSON.generate(task.to_h)))
      assert_equal task.id, restored.id
      assert_equal :primary, restored.source_storage_key
      assert_equal version, restored.source_version
      assert_equal "stale", restored.status
      assert_equal version_of(V2), restored.republish_version
      assert_equal "succeeded", restored.target(:backup_a).status
      assert_equal version.identity, restored.target(:backup_a).receipt.checksum
      assert_equal 1, restored.target(:backup_b).attempts
      assert_includes restored.target(:backup_b).last_error, "boom"
      assert_includes restored.stale_notice, version_of(V2).identity
    end
  end
end
