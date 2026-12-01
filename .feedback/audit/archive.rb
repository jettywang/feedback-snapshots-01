# frozen_string_literal: true

require "json"
require "digest"
require "time"

# Offline, dependency-free archive of PaperTrail versions for investigative
# review. The archive is a plain JSON-Lines "small table" (one flat record per
# line) whose fields mirror the real `versions` table, plus three audit fields
# (`id_source`, `cause`, `reified_from`). Every conclusion below is derived
# solely from the version rows themselves and their event attribution; nothing
# here consults the live application database.
module PaperTrailAudit
  COLUMN_HEADERS = %w[
    id id_source item_type item_id event whodunnit created_at
    cause reified_from object object_changes note
  ].freeze

  # Rows whose id comes from the original, monotonic `versions` table carry
  # `LOCAL_SEQUENCE`. Imported or re-keyed rows carry `IMPORT`; across the two
  # sources an integer id proves nothing about insertion order.
  LOCAL_SEQUENCE = "local-sequence"
  IMPORT = "import"

  DIRECT = "direct"
  ROLLBACK = "rollback"

  class VersionRow
    attr_accessor(*COLUMN_HEADERS.map(&:to_sym))

    def initialize(attributes = {})
      COLUMN_HEADERS.each do |column|
        public_send(:"#{column}=", attributes[column] || attributes[column.to_sym])
      end
      self.id_source ||= LOCAL_SEQUENCE
      self.cause ||= DIRECT
    end

    def int_id
      id.is_a?(String) && id.match?(/\A\d+\z/) ? id.to_i : nil
    end

    def local_sequence?
      id_source == LOCAL_SEQUENCE
    end

    def rollback?
      cause == ROLLBACK
    end

    def item_key
      [item_type, item_id]
    end

    def time
      Time.iso8601(created_at)
    end

    def object_hash
      parse_json(object)
    end

    def changes_hash
      parse_json(object_changes)
    end

    def to_h
      COLUMN_HEADERS.each_with_object({}) { |column, memo| memo[column] = public_send(column) }
    end

    private

    def parse_json(value)
      return {} if value.nil? || value.to_s.strip.empty?
      JSON.parse(value)
    end
  end

  class Archive
    attr_reader :path, :rows

    def initialize(path, rows)
      @path = path
      @rows = rows
    end

    def self.write!(path, rows)
      File.open(path, "w") do |file|
        rows.each { |row| file.puts(JSON.generate(row.to_h)) }
      end
      new(path, rows)
    end

    def self.load!(path)
      rows = File.readlines(path, chomp: true).reject(&:empty?).map do |line|
        VersionRow.new(JSON.parse(line))
      end
      new(path, rows)
    end

    def checksum
      Digest::SHA256.file(path).hexdigest
    end

    def item_keys
      rows.map(&:item_key).uniq.sort
    end

    def where_item(item_type, item_id)
      rows.select { |row| row.item_key == [item_type, item_id.to_s] }
    end

    # Per-entity history, the offline equivalent of walking `record.versions`.
    # Rows sort the way PaperTrail itself sorts: `created_at` first, then the
    # integer primary key (see PaperTrail::VersionConcern.timestamp_sort_order).
    def timeline(item_type, item_id)
      where_item(item_type, item_id).sort_by do |row|
        [row.time.to_r, row.int_id || (1.0 / 0.0), row.id.to_s]
      end
    end

    # Evidence for the ordering of two consecutive rows of one item.
    # Returns a hash with `:status` of :ordered, :tie_by_id or :undetermined.
    def transition_evidence(previous, current)
      if previous.time != current.time
        return ordered(previous, current, "created_at 时间戳严格递增，时间本身足以定序")
      end

      unless previous.local_sequence? && current.local_sequence?
        return undetermined(previous, current,
          "created_at 完全相同，且版本来自不同 id 来源（#{previous.id_source} / " \
          "#{current.id_source}），整数 id 不能跨来源证明先后")
      end

      previous_id = previous.int_id
      current_id = current.int_id
      if previous_id.nil? || current_id.nil? || previous_id == current_id
        return undetermined(previous, current,
          "created_at 完全相同，且缺少可比较的单调整数 id，无法定序")
      end

      tie_by_id(previous, current, previous_id, current_id)
    end

    # All groups of rows sharing an exact `created_at`, split into same-item
    # ties and cross-item ties. Cross-item rows can never share one history.
    def timestamp_ties
      rows.group_by(&:created_at).each_with_object([]) do |(timestamp, tied), memo|
        next if tied.size == 1
        memo << {
          timestamp: timestamp,
          same_item: tied.group_by(&:item_key).select { |_, group| group.size > 1 },
          cross_item: tied.map(&:item_key).uniq.size > 1,
          rows: tied.sort_by { |row| [row.item_type, row.item_id, row.int_id || 0] }
        }
      end
    end

    # Missing versions inside one item's local-sequence id chain. A gap does
    # not change the relative order of surviving rows, but it means the state
    # reconstruction is incomplete, so it is reported rather than hidden.
    def chain_gaps(item_type, item_id)
      local = timeline(item_type, item_id).select(&:local_sequence?).select(&:int_id)
      local.each_cons(2).with_object([]) do |(previous, current), gaps|
        distance = current.int_id - previous.int_id
        gaps << { after: previous, before: current, missing: distance - 1 } if distance > 1
      end
    end

    def rollback_rows
      rows.select(&:rollback?)
    end

    # A rollback row is only credible when its stored pre-state object equals
    # the object of the version it claims to restore.
    def verify_rollback(row)
      target = rows.find { |candidate| candidate.id == row.reified_from }
      return { status: :unverifiable, row: row, reason: "找不到 reified_from=#{row.reified_from} 的版本" } if target.nil?
      if row.object_hash == target.object_hash
        { status: :verified, row: row, target: target }
      else
        { status: :mismatch, row: row, target: target }
      end
    end

    private

    def ordered(previous, current, basis)
      { status: :ordered, previous: previous, current: current, basis: basis,
        uncertainty: nil }
    end

    def tie_by_id(previous, current, previous_id, current_id)
      direction = current_id > previous_id ? "之后" : "之前"
      basis =
        "created_at 完全相同（#{current.created_at}），时间戳无法区分；" \
        "两个版本同属原始 versions 表的单调整数 id，按 PaperTrail 自身的 " \
        "created_at, id 复合排序，id #{current_id} 在 id #{previous_id} #{direction}。" \
        "这是写入先后证据，不是亚秒级时间证据"
      { status: :tie_by_id, previous: previous, current: current, basis: basis,
        uncertainty: "同秒内无独立时间证据，若 id 非同一表连续分配则结论失效" }
    end

    def undetermined(previous, current, basis)
      { status: :undetermined, previous: previous, current: current, basis: basis,
        uncertainty: "保留不确定次序，不在单条历史中强行排列" }
    end
  end
end
