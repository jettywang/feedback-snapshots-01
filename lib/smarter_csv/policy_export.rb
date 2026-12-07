# frozen_string_literal: true

require "json"
require "digest"
require "securerandom"
require "fileutils"
require "time"

module SmarterCSV
  # Policy-bound CSV export for shared columns whose processing rule changes
  # between policy versions (e.g. a privacy masking upgrade).
  #
  # The core contract:
  #
  # * A {PolicyVersion} bundles one immutable field rule (a callable transform),
  #   a stable `policy_digest` over its canonical rule specification, and the
  #   {Approval} under which that version was published.
  # * A {Registry} keeps every version ever registered (so historical files
  #   stay interpretable) and tracks which version is currently active plus the
  #   authorization for each activate/switch/rollback event.
  # * A {WriteBinding} is captured exactly once, when a {BoundWriter} starts.
  #   It pins the policy version, its digest and the activation authorization
  #   for the whole lifetime of that writer. Switching or rolling back the
  #   registry while the writer is still buffering rows cannot change the rule
  #   used for its rows — the pinned transform is what is handed to
  #   `SmarterCSV::Writer` as a `value_converter`.
  # * {BoundWriter} writes to a private staging file through SmarterCSV and
  #   only publishes the final CSV (atomic rename) after `finalize` succeeded.
  #   On success it emits a {Receipt} that binds the delivered file's exact
  #   SHA-256 identity to the pinned policy version/digest and the approval
  #   attestation. On failure it emits a *failed* receipt with `approval: nil`
  #   and `approval_attestation.valid == false`, keeps the partial bytes under
  #   `quarantine/`, and never publishes a file at the public path.
  # * {ReadbackVerifier} reads a delivered file back with SmarterCSV and
  #   re-checks every cell against the policy named by the receipt — including
  #   when the registry has since switched or rolled back.
  #
  # The module is deliberately framework-agnostic: it builds on the public
  # `SmarterCSV::Writer` contract (`value_converters`, `#<<`, `#finalize`) and
  # its header-discovery buffering (rows are converted at `#<<` time and held
  # in the writer's temporary buffer until delivery).
  module PolicyExport
    RECEIPT_SCHEMA = "smarter-csv-policy-receipt/v1"
    AUDIT_SCHEMA = "smarter-csv-policy-audit/v1"
    RULE_SPEC_SCHEMA = "smarter-csv-field-rule/v1"

    class Error < SmarterCSV::Error; end
    class PolicyNotFound < Error; end
    class NoActivePolicy < Error; end
    class AlreadyFinished < Error; end

    # ISO-8601 (UTC) rendering for clock values; strings pass through.
    def self.iso8601(value)
      return value if value.is_a?(String)
      return value.utc.iso8601 if value.respond_to?(:utc)
      value.to_s
    end

    # An approval / authorization record. `status` is "granted" for records
    # that authorize a policy publication, switch or rollback.
    class Approval
      attr_reader :approval_id, :approver, :approved_at, :status, :role, :scope, :reactivates

      def initialize(approval_id:, approver:, approved_at:, status: "granted",
                     role: "policy_approval", scope: nil, reactivates: nil)
        @approval_id = approval_id.to_s
        @approver = approver
        @approved_at = approved_at
        @status = status.to_s
        @role = role
        @scope = scope
        @reactivates = reactivates
      end

      def granted?
        @status == "granted"
      end

      def to_h
        {
          "approval_id" => @approval_id,
          "approver" => @approver,
          "approved_at" => @approved_at,
          "status" => @status,
          "role" => @role,
          "scope" => @scope,
          "reactivates" => @reactivates
        }.compact
      end
    end

    # One immutable version of the processing rule for a shared CSV field.
    # The `transform` callable is the actual value conversion handed to
    # SmarterCSV::Writer; `spec` is the human/auditable description of the
    # rule and is hashed into `policy_digest` so a receipt can name the exact
    # rule body, not just a label.
    class PolicyVersion
      attr_reader :version, :field, :rule_id, :spec, :approval, :description

      def initialize(version:, field:, rule_id:, transform:, spec: {},
                     approval: nil, description: nil)
        raise ArgumentError, "version is required" if version.nil? || version.to_s.empty?
        raise ArgumentError, "field is required" if field.nil? || field.to_s.empty?
        raise ArgumentError, "rule_id is required" if rule_id.nil? || rule_id.to_s.empty?
        raise ArgumentError, "transform must be callable" unless transform.respond_to?(:call)

        @version = version.to_s
        @field = field.to_s
        @rule_id = rule_id.to_s
        @transform = transform
        @spec = spec.dup.freeze
        @approval = approval
        @description = description
        @policy_digest = Digest::SHA256.hexdigest(canonical_json)
      end

      def policy_digest
        @policy_digest
      end

      # Apply this policy's field rule to one source value.
      def convert(value)
        @transform.call(value)
      end

      # Historical interpretation helper: does an observed read-back cell equal
      # what this policy's rule produces from the original source value?
      def output_matches?(source_value, observed_value)
        convert(source_value).to_s == observed_value.to_s
      end

      def canonical_spec
        {
          "schema" => RULE_SPEC_SCHEMA,
          "version" => @version,
          "field" => @field,
          "rule_id" => @rule_id,
          "spec" => @spec
        }
      end

      def canonical_json
        JSON.generate(canonical_spec)
      end

      def to_h
        {
          "version" => @version,
          "field" => @field,
          "rule_id" => @rule_id,
          "policy_digest" => @policy_digest,
          "canonical_spec" => canonical_spec,
          "description" => @description,
          "approval" => @approval&.to_h
        }.compact
      end
    end

    # Catalog of every policy version and the active/activation state. All
    # registered versions stay resolvable forever, so old files can be
    # re-interpreted under the rule they were generated with.
    class Registry
      def initialize(policies = [], clock: -> { Time.now })
        @policies = {}
        @activations = []
        @clock = clock
        @mutex = Mutex.new
        Array(policies).each { |policy| register(policy) }
        @current_version = nil
      end

      def register(policy)
        unless policy.is_a?(PolicyVersion)
          raise ArgumentError, "expected a SmarterCSV::PolicyExport::PolicyVersion, got #{policy.class}"
        end
        @policies[policy.version] = policy
        policy
      end

      def fetch(version)
        @policies[version.to_s] ||
          raise(PolicyNotFound,
                "unknown policy version #{version.inspect}; registered: #{@policies.keys.inspect}")
      end

      def versions
        @policies.keys.dup
      end

      def current
        @mutex.synchronize { @policies[@current_version] }
      end

      def current_version
        @mutex.synchronize { @current_version }
      end

      def activation_history
        @activations.dup
      end

      # Activate `version` as the policy for new writes. `authorization` is the
      # Approval (or its hash) that authorizes this switch; it is recorded on
      # the activation event and snapshotted by writers started afterwards.
      def activate!(version, authorization: nil, reason: nil, action: "activate")
        policy = fetch(version)
        authorization_hash = authorization.respond_to?(:to_h) ? authorization.to_h : authorization
        event = nil
        @mutex.synchronize do
          @current_version = policy.version
          event = {
            "at" => PolicyExport.iso8601(@clock.call),
            "action" => action,
            "version" => policy.version,
            "rule_id" => policy.rule_id,
            "reason" => reason,
            "authorization" => authorization_hash
          }
          @activations << event
        end
        event
      end

      # Policy switch to another registered version, recorded as a `switch`
      # activation (distinct from an initial `activate` and a `rollback`).
      def switch!(version, authorization: nil, reason: nil)
        activate!(version, authorization: authorization, reason: reason, action: "switch")
      end

      # Emergency/planned rollback: re-activates a previously approved version
      # under an explicit rollback authorization.
      def rollback!(version, authorization:, reason: "rollback to a previously approved policy")
        activate!(version, authorization: authorization, reason: reason, action: "rollback")
      end

      # Returns [PolicyVersion, activation_event] for the active policy.
      def current_snapshot
        @mutex.synchronize do
          raise NoActivePolicy, "no policy version is active; call Registry#activate! first" if @current_version.nil?

          [@policies[@current_version], @activations.last]
        end
      end
    end

    # Immutable per-write binding captured at writer start. This is the only
    # object through which a BoundWriter touches policy state, so a later
    # registry switch/rollback cannot alter the rule of an in-flight write.
    class WriteBinding
      attr_reader :writer_id, :started_at, :policy, :activation

      def initialize(policy:, activation:, writer_id: nil, started_at: nil)
        @writer_id = writer_id || "w-#{SecureRandom.uuid}"
        @started_at = started_at || Time.now
        @policy = policy
        @activation = activation || {}
      end

      def self.capture(registry, clock: -> { Time.now }, writer_id: nil)
        policy, activation = registry.current_snapshot
        new(
          policy: policy,
          activation: activation,
          writer_id: writer_id,
          started_at: clock.call
        )
      end

      # The authorization attached to the activation that was current when the
      # write started (Approval#to_h hash, or nil).
      def authorization
        @activation["authorization"]
      end

      def to_h
        {
          "writer_id" => @writer_id,
          "started_at" => PolicyExport.iso8601(@started_at),
          "policy" => @policy.to_h,
          "activation" => @activation
        }
      end
    end

    # A receipt document (delivered or failed) plus its JSON file path.
    class Receipt
      attr_reader :data, :path

      def initialize(data, path: nil)
        @data = data
        @path = path
      end

      def status
        @data["status"]
      end

      def delivered?
        status == "delivered"
      end

      def failed?
        status == "failed"
      end

      def file_name
        @data.dig("file", "name")
      end

      def sha256
        @data.dig("file", "sha256")
      end

      def policy_version
        @data.dig("policy", "version")
      end

      # The approval block asserted for this artifact. Always nil on failed
      # receipts — an incomplete file is never labeled with a valid approval.
      def approval
        @data["approval"]
      end

      def approval_valid?
        @data.dig("approval_attestation", "valid") == true
      end

      def to_json(*)
        JSON.pretty_generate(@data, ascii_only: false)
      end

      def write!(path)
        FileUtils.mkdir_p(File.dirname(path))
        File.open(path, "w:UTF-8") { |file| file.write(to_json) }
        @path = path
        self
      end
    end

    # IO wrapper that simulates a write failure after `fail_after_bytes` have
    # been accepted. The prefix is actually written to the underlying IO first,
    # so callers observe a genuine partial artifact.
    class FaultyWriteIO
      attr_reader :written_bytes, :fail_after_bytes

      def initialize(io, fail_after_bytes:, error_class: Errno::EIO, message: "simulated write failure")
        @io = io
        @fail_after_bytes = fail_after_bytes
        @error_class = error_class
        @message = message
        @written_bytes = 0
      end

      def write(string)
        payload = string.to_s
        if @written_bytes + payload.bytesize > @fail_after_bytes
          allowed = @fail_after_bytes - @written_bytes
          if allowed.positive?
            prefix = payload.byteslice(0, allowed)
            @io.write(prefix)
            @written_bytes += allowed
          end

          raise @error_class.new("#{@message} (after #{@written_bytes} bytes)")
        end

        @io.write(payload)
        @written_bytes += payload.bytesize
        payload.bytesize
      end

      def flush
        @io.flush
      end

      def close
        @io.close
      end

      def closed?
        @io.closed?
      end
    end

    # Append-only JSON-lines audit trail of activation and delivery events.
    class AuditLog
      attr_reader :path

      def initialize(path, clock: -> { Time.now })
        @path = path
        @clock = clock
        FileUtils.mkdir_p(File.dirname(path))
      end

      def append(event)
        record = {
          "at" => PolicyExport.iso8601(@clock.call),
          "schema" => AUDIT_SCHEMA
        }.merge(event.transform_keys(&:to_s))
        File.open(@path, "a:UTF-8") do |file|
          file.write(JSON.generate(record, ascii_only: false) << "\n")
        end
        record
      end

      def events
        return [] unless File.exist?(@path)

        File.readlines(@path, chomp: true)
           .reject { |line| line.strip.empty? }
           .map { |line| JSON.parse(line) }
      end
    end

    # Owns the evidence directory layout (`csv/` public files, `receipts/`
    # sidecar receipts, `quarantine/` partial artifacts, `evidence/` read-back
    # reports) and creates {BoundWriter}s.
    class Exporter
      attr_reader :root, :csv_dir, :receipt_dir, :quarantine_dir, :evidence_dir,
                  :audit, :registry, :clock

      def initialize(root, registry:, clock: -> { Time.now })
        @root = File.expand_path(root)
        @csv_dir = File.join(@root, "csv")
        @receipt_dir = File.join(@root, "receipts")
        @quarantine_dir = File.join(@root, "quarantine")
        @evidence_dir = File.join(@root, "evidence")
        FileUtils.mkdir_p([@csv_dir, @receipt_dir, @quarantine_dir, @evidence_dir])

        @registry = registry
        @clock = clock
        @audit = AuditLog.new(File.join(@root, "audit-log.ndjson"), clock: clock)
      end

      # Start one policy-bound write. The policy/approval snapshot is captured
      # here, before any row is fed. `fault` is passed to {FaultyWriteIO} to
      # simulate a delivery write failure.
      def start(file_name, fault: nil, writer_id: nil)
        binding = WriteBinding.capture(@registry, clock: @clock, writer_id: writer_id)
        BoundWriter.new(exporter: self, file_name: file_name, binding: binding, fault: fault)
      end

      def published_path(file_name)
        File.join(@csv_dir, file_name)
      end

      def receipt_path_for(file_name, failed: false)
        base = file_name.to_s.sub(/\.csv\z/i, "")
        suffix = failed ? ".failed-receipt.json" : ".receipt.json"
        File.join(@receipt_dir, "#{base}#{suffix}")
      end

      def relative_to_root(path)
        File.expand_path(path).sub("#{@root}#{File::SEPARATOR}", "")
      end
    end

    # A single policy-bound CSV write lifecycle. Mirrors SmarterCSV::Writer's
    # `<<` / `finalize` vocabulary so existing writer code can be wrapped with
    # minimal changes.
    class BoundWriter
      attr_reader :binding, :file_name, :row_count, :fault, :staging_path, :csv_writer

      def initialize(exporter:, file_name:, binding:, fault: nil)
        if file_name.nil? || file_name.to_s.empty?
          raise ArgumentError, "file_name is required"
        end
        unless file_name.to_s.downcase.end_with?(".csv")
          raise ArgumentError, "file_name must end with .csv: #{file_name.inspect}"
        end

        @exporter = exporter
        @file_name = file_name.to_s
        @binding = binding
        @fault = fault
        @row_count = 0
        @finished = false
        # Header names in first-seen order, mirroring SmarterCSV::Writer's
        # on-the-fly header discovery. The Writer class in this snapshot does
        # not expose its `headers` reader on instances, so the bound writer
        # tracks the same observable order for its receipt.
        @header_names = []

        # Private staging destination: the public csv/ path only appears after
        # a successful finalize + receipt + atomic rename.
        @staging_path = File.join(
          exporter.csv_dir,
          ".#{@file_name}.staging-#{binding.writer_id}.csv"
        )
        @staging_file = File.open(@staging_path, "w+:UTF-8")
        @io = fault ? FaultyWriteIO.new(@staging_file, **fault) : @staging_file

        # Pin the rule via the public SmarterCSV value_converters contract.
        # Both symbol and string keys are supplied so symbol-keyed and
        # string-keyed source hashes both resolve to the pinned transform.
        field = binding.policy.field
        pinned_transform = ->(value) { binding.policy.convert(value) }
        converters = {
          field.to_sym => pinned_transform,
          field.to_s => pinned_transform
        }

        @csv_writer = SmarterCSV::Writer.new(@io, value_converters: converters)
      end

      def writer_id
        @binding.writer_id
      end

      def policy
        @binding.policy
      end

      def finished?
        @finished
      end

      # Append one Hash, an Array of Hashes, or nested arrays — same inputs as
      # SmarterCSV::Writer#<<. Rows are converted with the pinned policy at
      # ingestion time and buffered by SmarterCSV until finalize.
      def <<(data)
        observe_headers(data)
        @csv_writer << data
        @row_count += count_rows(data)
        self
      end
      alias write <<

      # Complete the write: finalize SmarterCSV, hash the staging bytes, write
      # the delivered receipt, then atomically publish the public CSV. Any
      # failure is captured as a failed receipt (never raised for delivery
      # faults) so callers always get an auditable {Receipt}.
      def finish!
        raise AlreadyFinished, "writer #{writer_id} for #{@file_name} already finished" if @finished

        @finished = true
        finalized_at = @exporter.clock.call

        begin
          @csv_writer.finalize
          close_staging_file

          identity = file_identity(@staging_path)
          receipt_data = build_delivered_receipt(identity, finalized_at)
          receipt = Receipt.new(receipt_data)
          receipt.write!(@exporter.receipt_path_for(@file_name))

          File.rename(@staging_path, @exporter.published_path(@file_name))

          @exporter.audit.append(
            "event" => "write_delivered",
            "writer_id" => writer_id,
            "file" => @file_name,
            "receipt" => File.basename(receipt.path),
            "sha256" => identity["sha256"],
            "byte_size" => identity["byte_size"],
            "row_count" => @row_count,
            "policy_version" => policy.version,
            "policy_digest" => policy.policy_digest,
            "approval_id" => authorization_id
          )
          receipt
        rescue StandardError => error
          handle_failure(error, finalized_at)
        end
      end
      alias finalize finish!

      private

      def authorization_id
        @binding.authorization&.dig("approval_id")
      end

      def close_staging_file
        @staging_file.close unless @staging_file.closed?
      rescue IOError
        nil
      end

      def file_identity(path)
        bytes = File.binread(path)
        {
          "sha256" => Digest::SHA256.hexdigest(bytes),
          "byte_size" => bytes.bytesize
        }
      end

      def header_names
        @header_names.dup
      end

      # Walk the payload in the same order SmarterCSV::Writer#<< recurses and
      # record header names in first-seen order (keys are rendered with #to_s
      # in the header line).
      def observe_headers(data)
        case data
        when Hash
          data.each_key do |key|
            name = key.to_s
            @header_names << name unless @header_names.include?(name)
          end
        when Array
          data.each { |item| observe_headers(item) }
        else
          # Unsupported payload types are rejected by SmarterCSV::Writer#<<.
          nil
        end
      end

      def build_delivered_receipt(identity, finalized_at)
        {
          "schema" => RECEIPT_SCHEMA,
          "receipt_id" => "rcpt-#{SecureRandom.uuid}",
          "status" => "delivered",
          "generated_at" => PolicyExport.iso8601(finalized_at),
          "writer_id" => writer_id,
          "binding_started_at" => PolicyExport.iso8601(@binding.started_at),
          "file" => {
            "name" => @file_name,
            "relative_path" => File.join("csv", @file_name),
            "sha256" => identity["sha256"],
            "byte_size" => identity["byte_size"],
            "row_count" => @row_count,
            "header" => header_names
          },
          "policy" => policy.to_h,
          "approval" => @binding.authorization,
          "activation" => @binding.activation,
          "approval_attestation" => {
            "valid" => true,
            "status" => "attested",
            "attested_for_sha256" => identity["sha256"],
            "attested_at" => PolicyExport.iso8601(finalized_at)
          }
        }
      end

      def handle_failure(error, finalized_at)
        close_staging_file

        partial = nil
        if File.exist?(@staging_path)
          identity =
            begin
              file_identity(@staging_path)
            rescue StandardError
              { "sha256" => nil, "byte_size" => 0 }
            end

          quarantine_path = File.join(
            @exporter.quarantine_dir,
            "#{@file_name}.partial.#{writer_id}.csv"
          )
          begin
            File.rename(@staging_path, quarantine_path)
          rescue SystemCallError
            FileUtils.cp(@staging_path, quarantine_path)
            File.delete(@staging_path) rescue nil # rubocop:disable Style/RescueModifier
          end

          partial = {
            "path" => @exporter.relative_to_root(quarantine_path),
            "sha256" => identity["sha256"],
            "byte_size" => identity["byte_size"]
          }
        end

        receipt_data = {
          "schema" => RECEIPT_SCHEMA,
          "receipt_id" => "rcpt-#{SecureRandom.uuid}",
          "status" => "failed",
          "generated_at" => PolicyExport.iso8601(finalized_at),
          "writer_id" => writer_id,
          "binding_started_at" => PolicyExport.iso8601(@binding.started_at),
          "file" => {
            "name" => @file_name,
            "relative_path" => File.join("csv", @file_name),
            "published" => false,
            "row_count_attempted" => @row_count,
            "header" => header_names
          },
          "policy" => policy.to_h,
          # The policy/authorization the write attempted is retained for audit,
          # but it is NOT an approval of the incomplete artifact.
          "attempted_approval" => @binding.authorization,
          "approval" => nil,
          "approval_attestation" => {
            "valid" => false,
            "status" => "not_attested",
            "reason" => "delivery_failed_before_publication",
            "detail" => "#{error.class}: #{error.message}"
          },
          "error" => {
            "class" => error.class.name,
            "message" => error.message
          },
          "partial_artifact" => partial
        }

        receipt = Receipt.new(receipt_data)
        receipt.write!(@exporter.receipt_path_for(@file_name, failed: true))

        @exporter.audit.append(
          "event" => "write_failed",
          "writer_id" => writer_id,
          "file" => @file_name,
          "receipt" => File.basename(receipt.path),
          "error_class" => error.class.name,
          "error_message" => error.message,
          "policy_version" => policy.version,
          "policy_digest" => policy.policy_digest,
          "attempted_approval_id" => authorization_id,
          "approval_valid" => false,
          "partial_artifact" => partial&.dig("path")
        )

        receipt
      end

      def count_rows(data)
        case data
        when Hash
          1
        when Array
          data.sum { |item| count_rows(item) }
        when NilClass
          0
        else
          0
        end
      end
    end

    # Reads delivered files back with SmarterCSV and verifies identity + rule
    # conformance against the policy version named in each receipt.
    class ReadbackVerifier
      attr_reader :root, :registry

      def initialize(root, registry:)
        @root = File.expand_path(root)
        @registry = registry
      end

      # Raw string-cell read-back (numeric conversion disabled so masked and
      # service-number text is preserved exactly).
      def read_csv(relative_path)
        path = File.join(@root, relative_path)
        rows = SmarterCSV.process(
          path,
          strings_as_keys: true,
          convert_values_to_numeric: false
        )
        rows.map { |row| row.transform_keys(&:to_s) }
      end

      # `sources_by_id` maps the row `id` value to the original source hash used
      # for the write, enabling re-computation of every policy's output.
      def verify(receipt, sources_by_id: {})
        data = receipt.is_a?(Receipt) ? receipt.data : receipt
        relative_path = data.dig("file", "relative_path")
        path = File.join(@root, relative_path)

        actual_bytes = File.binread(path)
        actual_sha = Digest::SHA256.hexdigest(actual_bytes)
        rows = read_csv(relative_path)

        bound_policy = @registry.fetch(data.dig("policy", "version"))
        field = bound_policy.field

        row_checks = rows.map do |row|
          row_id = row["id"]
          observed = row[field].to_s
          source = sources_by_id[row_id.to_s] || sources_by_id[row_id]

          comparisons = @registry.versions.map do |version|
            policy = @registry.fetch(version)
            source_field =
              if source && (source.key?(field) || source.key?(field.to_sym))
                source[field] || source[field.to_sym]
              end
            expected = source_field.nil? ? nil : policy.convert(source_field.to_s).to_s

            {
              "version" => version,
              "expected" => expected,
              "matches" => expected.nil? ? nil : expected == observed
            }
          end

          bound_comparison = comparisons.find { |c| c["version"] == bound_policy.version }

          {
            "id" => row_id,
            "observed" => observed,
            "source_value" => source ? (source[field] || source[field.to_sym]) : nil,
            "bound_policy_version" => bound_policy.version,
            "bound_expected" => bound_comparison&.dig("expected"),
            "matches_bound_policy" => bound_comparison ? bound_comparison["matches"] == true : false,
            "policy_comparisons" => comparisons,
            "invariant_across_all_policies" => comparisons.any? && comparisons.all? { |c| c["matches"] == true }
          }
        end

        {
          "receipt_id" => data["receipt_id"],
          "status" => data["status"],
          "file_name" => data.dig("file", "name"),
          "relative_path" => relative_path,
          "expected_sha256" => data.dig("file", "sha256"),
          "actual_sha256" => actual_sha,
          "identity_match" => actual_sha == data.dig("file", "sha256"),
          "readback_row_count" => rows.size,
          "bound_policy_version" => bound_policy.version,
          "bound_policy_digest" => bound_policy.policy_digest,
          "approval_id" => data.dig("approval", "approval_id"),
          "approval_attestation_valid" => data.dig("approval_attestation", "valid") == true,
          "readback_rows" => rows,
          "row_checks" => row_checks,
          "all_rows_match_bound_policy" => row_checks.any? && row_checks.all? { |check| check["matches_bound_policy"] }
        }
      end
    end
  end
end
