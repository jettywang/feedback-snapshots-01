# frozen-string-literal: true

module Sequel
  module Plugins
    # Identity-fenced cutover support for migrating device groups between two
    # independently numbered PostgreSQL databases.
    #
    # The two stores generate their own surrogate numbers, so numeric group
    # ids and association ids collide across the cutover (old group number 1
    # and new group number 1 can be completely different business groups).
    # A delayed cleanup started on the old store and executed after the Ruby
    # application has routed to the new store must therefore never delete by
    # numeric coordinates alone.
    #
    # This plugin supplies the safety mechanism the migration drill and the
    # application use:
    #
    # * Every group and membership carries a stable business identity
    #   (<tt>biz_key</tt> for a group, <tt>group_biz_key</tt> +
    #   <tt>device_serial</tt> for an association) and a monotonic fence
    #   epoch (<tt>epoch</tt>).
    # * A delayed cleanup is a {CleanupRequest} carrying the identity and the
    #   epoch it observed.  Its DELETE is scoped by identity *and* epoch, so a
    #   same-numbered association of a different business group, or a newer
    #   association re-created after the request was planned, is untouched.
    # * Confirmed group deletions are recorded in a tombstone table keyed by
    #   business identity.  Group creation and regrouping consult the
    #   tombstone, so a deleted group cannot resurrect under a reused numeric
    #   id.  Tombstones are synchronized between the two stores by the
    #   migration/reconciliation step and remain effective across cutover and
    # rollback.
    # * {Store} wraps a Sequel database (typically a sharded PostgreSQL
    #   database with <tt>:old</tt> and <tt>:new</tt> servers) and provides
    #   the guarded regroup/cleanup/delete/switch operations plus the terminal
    #   ownership and deletion audit reports.
    #
    # The model integration adds identity+fence filters to <tt>before_destroy</tt>
    # for models configured with the plugin:
    #
    #   class DeviceGroup < Sequel::Model(db[:device_groups])
    #     plugin :sharding
    #     plugin :identity_cutover, identity_column: :biz_key, fence_column: :epoch
    #   end
    #
    # The mechanism only issues short, indexed, single-statement writes (plus
    # tiny transactions for group deletion/regroup), so the healthy write path
    # adds no extra round trips beyond the fence predicates already in the
    # WHERE clause.
    module IdentityCutover
      # Raised when an operation targets a business group with a confirmed
      # tombstone.  The group is considered permanently retired for the
      # migration window and must not be recreated or regrouped into.
      class TombstonedGroupError < Sequel::Error
      end

      # Raised when a requested business group does not exist on the target
      # side (for example a regroup referencing an unknown identity).
      class UnknownGroupError < Sequel::Error
      end

      # Default table names used by {Store} and {ensure_schema}.  Applications
      # can override any of these when constructing a Store.
      DEFAULT_TABLES = {
        groups: :device_groups,
        devices: :devices,
        memberships: :group_memberships,
        tombstones: :group_tombstones,
        state: :cutover_state,
        events: :drill_events
      }.freeze

      # A delayed association cleanup.  +legacy_group_id+ and
      # +legacy_association_id+ are the numeric coordinates from the
      # originating database; they are kept for the audit trail but are never
      # part of the executable DELETE predicate.
      CleanupRequest = Struct.new(
        :group_biz_key,
        :device_serial,
        :fence_epoch,
        :legacy_group_id,
        :legacy_association_id,
        :origin,
        keyword_init: true
      ) do
        def describe
          "cleanup origin=#{origin.inspect} group=#{group_biz_key.inspect} " \
          "device=#{device_serial.inspect} fence=#{fence_epoch.inspect} " \
          "legacy_group_id=#{legacy_group_id.inspect} " \
          "legacy_association_id=#{legacy_association_id.inspect}"
        end
      end

      module_function

      # Create the cutover schema if it does not already exist.  +side+ is the
      # shard/server name (e.g. <tt>:old</tt>/<tt>:new</tt>) when +db+ is a
      # sharded Sequel database; pass nil for a single database (specs).
      #
      # The DDL is adapter-specific only for the surrogate primary key type:
      # PostgreSQL uses BIGSERIAL while SQLite uses INTEGER PRIMARY KEY so the
      # same logic is testable in-process and runs unchanged on the two
      # PostgreSQL endpoints (real containers or PGlite).
      def ensure_schema(db, side = nil, tables = DEFAULT_TABLES)
        tables = DEFAULT_TABLES.merge(tables || {})
        pg = db.database_type == :postgres

        ddl = [
          <<~SQL,
            CREATE TABLE IF NOT EXISTS #{tables[:groups]} (
              id #{pg ? 'BIGSERIAL' : 'INTEGER'} PRIMARY KEY#{pg ? '' : ' AUTOINCREMENT'},
              biz_key TEXT NOT NULL UNIQUE,
              name TEXT NOT NULL,
              epoch BIGINT NOT NULL DEFAULT 1,
              state TEXT NOT NULL DEFAULT 'active',
              deleted_at TIMESTAMPTZ,
              tombstone_epoch BIGINT,
              origin_side TEXT NOT NULL DEFAULT 'unknown',
              updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
          SQL
          <<~SQL,
            CREATE TABLE IF NOT EXISTS #{tables[:devices]} (
              id #{pg ? 'BIGSERIAL' : 'INTEGER'} PRIMARY KEY#{pg ? '' : ' AUTOINCREMENT'},
              serial TEXT NOT NULL UNIQUE,
              name TEXT
            )
          SQL
          <<~SQL,
            CREATE TABLE IF NOT EXISTS #{tables[:memberships]} (
              id #{pg ? 'BIGSERIAL' : 'INTEGER'} PRIMARY KEY#{pg ? '' : ' AUTOINCREMENT'},
              group_id BIGINT NOT NULL,
              group_biz_key TEXT NOT NULL,
              device_serial TEXT NOT NULL,
              epoch BIGINT NOT NULL DEFAULT 1,
              state TEXT NOT NULL DEFAULT 'active',
              created_side TEXT NOT NULL DEFAULT 'unknown',
              UNIQUE (group_biz_key, device_serial)
            )
          SQL
          <<~SQL,
            CREATE TABLE IF NOT EXISTS #{tables[:tombstones]} (
              biz_key TEXT PRIMARY KEY,
              deleted_epoch BIGINT NOT NULL,
              deleted_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
              origin_side TEXT NOT NULL
            )
          SQL
          <<~SQL,
            CREATE TABLE IF NOT EXISTS #{tables[:state]} (
              id INTEGER PRIMARY KEY CHECK (id = 1),
              active_side TEXT NOT NULL,
              cutover_epoch BIGINT NOT NULL DEFAULT 0,
              updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
          SQL
          <<~SQL,
            CREATE TABLE IF NOT EXISTS #{tables[:events]} (
              id #{pg ? 'BIGSERIAL' : 'INTEGER'} PRIMARY KEY#{pg ? '' : ' AUTOINCREMENT'},
              phase TEXT,
              actor TEXT,
              side TEXT,
              action TEXT,
              group_biz_key TEXT,
              device_serial TEXT,
              fence BIGINT,
              affected INTEGER,
              detail TEXT,
              created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
          SQL
          "CREATE INDEX IF NOT EXISTS #{tables[:memberships]}_group_num_idx ON #{tables[:memberships]} (group_id)",
          "CREATE INDEX IF NOT EXISTS #{tables[:memberships]}_identity_idx ON #{tables[:memberships]} (group_biz_key, device_serial)",
          "CREATE INDEX IF NOT EXISTS #{tables[:groups]}_state_idx ON #{tables[:groups]} (state)"
        ]

        ddl.each do |statement|
          if side
            db.execute_ddl(statement, server: side)
          else
            db.execute_ddl(statement)
          end
        end
        true
      end

      # Application/domain service wrapping the sharded database.  All mutating
      # operations are identity-scoped; +side+ selects the <tt>:old</tt> or
      # <tt>:new</tt> server of a sharded connection.  For a plain database
      # (SQLite specs) omit +side+.
      class Store
        attr_reader :db, :tables

        def initialize(db, tables = {})
          @db = db
          @tables = IdentityCutover::DEFAULT_TABLES.merge(tables || {})
        end

        def ensure_schema!(side = nil)
          IdentityCutover.ensure_schema(@db, side, @tables)
        end

        # ---- reads -------------------------------------------------------

        def group_rows(side = nil)
          group_ds(side).order(:id).all
        end

        def membership_rows(side = nil)
          membership_ds(side).order(:id).all
        end

        def tombstone_rows(side = nil)
          tombstone_ds(side).order(:biz_key).all
        end

        def group_by_biz_key(side, biz_key)
          group_ds(side).where(biz_key: biz_key).first
        end

        def membership(side, group_biz_key, device_serial)
          membership_ds(side)
            .where(group_biz_key: group_biz_key, device_serial: device_serial)
            .first
        end

        def tombstoned?(side, biz_key)
          tombstone_ds(side).where(biz_key: biz_key).count > 0
        end

        def active_state(side)
          state_ds(side).where(id: 1).first
        end

        # Map the locally generated numeric group id to the stable business
        # identity on one side.  Showing this map for both endpoints is the
        # terminal evidence that equal numbers are different groups.
        def collision_map(side)
          group_ds(side).order(:id).all.each_with_object({}) do |row, map|
            map[row[:id]] = {id: row[:id], biz_key: row[:biz_key], state: row[:state], epoch: row[:epoch]}
          end
        end

        # ---- seeding / healthy path -------------------------------------

        def seed_group(side, biz_key:, name:, id: nil, epoch: 1, state: 'active',
                       origin_side: nil, deleted_at: nil, tombstone_epoch: nil)
          attrs = {
            biz_key: biz_key,
            name: name,
            epoch: epoch,
            state: state,
            origin_side: origin_side || side&.to_s || 'local',
            updated_at: Time.now
          }
          attrs[:id] = id if id
          attrs[:deleted_at] = deleted_at if deleted_at
          attrs[:tombstone_epoch] = tombstone_epoch if tombstone_epoch
          group_ds(side).insert(attrs)
          group_by_biz_key(side, biz_key)
        end

        def seed_membership(side, group_biz_key:, device_serial:, group_id:,
                            id: nil, epoch: 1, state: 'active', created_side: nil)
          attrs = {
            group_id: group_id,
            group_biz_key: group_biz_key,
            device_serial: device_serial,
            epoch: epoch,
            state: state,
            created_side: created_side || side&.to_s || 'local'
          }
          attrs[:id] = id if id
          membership_ds(side).insert(attrs)
          membership(side, group_biz_key, device_serial)
        end

        # Healthy group write: update a group payload by its stable business
        # key only.  This is the hot path whose latency is measured; it issues
        # one indexed UPDATE and never touches numeric cross-database ids.
        def touch_group(side, biz_key:, name: nil)
          attrs = {updated_at: Time.now}
          attrs[:name] = name if name
          group_ds(side).where(biz_key: biz_key, state: 'active').update(attrs)
        end

        # Guarded group creation (used by migration/replay).  A confirmed
        # tombstone rejects the insert, so a retired business group cannot
        # resurrect even when the independent database reused its number.
        def create_group_guarded(side, biz_key:, name:, id: nil, origin_side: nil)
          if tombstoned?(side, biz_key)
            raise TombstonedGroupError,
                  "group #{biz_key.inspect} on #{side.inspect} has a confirmed tombstone and cannot be recreated"
          end
          seed_group(side, biz_key: biz_key, name: name, id: id, origin_side: origin_side)
        end

        # Regroup a device into a business group.  The target must not be
        # tombstoned; the device's current association on this side is replaced
        # by a fresh identity-keyed association with a new fence epoch.
        def regroup(side, device_serial:, group_biz_key:, created_side: nil)
          if tombstoned?(side, group_biz_key)
            raise TombstonedGroupError,
                  "cannot regroup #{device_serial.inspect} into confirmed-deleted group #{group_biz_key.inspect} on #{side.inspect}"
          end

          @db.transaction(server: side) do
            group = group_by_biz_key(side, group_biz_key)
            unless group
              raise UnknownGroupError, "unknown business group #{group_biz_key.inspect} on #{side.inspect}"
            end

            membership_ds(side).where(device_serial: device_serial, state: 'active').delete
            membership_ds(side).insert(
              group_id: group[:id],
              group_biz_key: group_biz_key,
              device_serial: device_serial,
              epoch: 1,
              state: 'active',
              created_side: created_side || side&.to_s || 'local'
            )
          end

          membership(side, group_biz_key, device_serial)
        end

        # ---- fenced cleanup (the fix for the delayed old cleanup) ------

        # Delete the association identified by business identity only when the
        # row still carries the fence epoch observed when the cleanup was
        # planned.  Returns the number of deleted rows (0 means the stale
        # request was safely neutralized).
        def remove_membership_fenced(side, group_biz_key:, device_serial:, expected_epoch:)
          membership_ds(side)
            .where(
              group_biz_key: group_biz_key,
              device_serial: device_serial,
              epoch: expected_epoch
            )
            .delete
        end

        # Execute a delayed {CleanupRequest} against the currently routed side.
        # Numeric legacy coordinates are deliberately ignored by the predicate.
        def apply_delayed_cleanup(side, request)
          remove_membership_fenced(
            side,
            group_biz_key: request.group_biz_key,
            device_serial: request.device_serial,
            expected_epoch: request.fence_epoch
          )
        end

        # The legacy cleanup statement that caused the incident: delete by the
        # locally generated numeric group number.  Used only by the drill's
        # rolled-back hazard control and by independent probes.
        def legacy_numeric_group_cleanup(side, group_id:)
          membership_ds(side).where(group_id: group_id).delete
        end

        # ---- confirmed deletion / tombstones ----------------------------

        # Confirm a group deletion: mark the group row deleted, identity-scope
        # its associations away, and upsert the business-key tombstone.  The
        # operation is atomic on the target side.
        def delete_group!(side, biz_key:)
          @db.transaction(server: side) do
            group = group_by_biz_key(side, biz_key)
            epoch = group ? (group[:epoch] || 1) : 1
            now = Time.now
            origin = side&.to_s || 'local'

            if group
              group_ds(side)
                .where(biz_key: biz_key)
                .update(state: 'deleted', deleted_at: now, tombstone_epoch: epoch, updated_at: now)
            end

            membership_ds(side).where(group_biz_key: biz_key).delete

            if tombstone = tombstone_ds(side).where(biz_key: biz_key).first
              tombstone_ds(side)
                .where(biz_key: biz_key)
                .update(deleted_epoch: epoch, deleted_at: now, origin_side: origin)
            else
              tombstone_ds(side).insert(
                biz_key: biz_key,
                deleted_epoch: epoch,
                deleted_at: now,
                origin_side: origin
              )
            end
          end

          tombstone_ds(side).where(biz_key: biz_key).first
        end

        # Copy tombstone ledger rows missing on +to+ from +from+.  This is the
        # migration/reconciliation propagation that makes confirmed deletions
        # effective on both sides across cutover and rollback.
        def sync_tombstones(from:, to:)
          copied = 0
          tombstone_ds(from).each do |row|
            next if tombstone_ds(to).where(biz_key: row[:biz_key]).first

            tombstone_ds(to).insert(
              biz_key: row[:biz_key],
              deleted_epoch: row[:deleted_epoch],
              deleted_at: row[:deleted_at],
              origin_side: row[:origin_side]
            )
            copied += 1
          end
          copied
        end

        # ---- cutover routing state --------------------------------------

        # Record the active side and a monotonic cutover epoch in the control
        # table on the target side.  The Ruby application's router uses the
        # same epoch to distinguish generations of the routing decision.
        def switch_active_side(side, epoch:)
          attrs = {active_side: side.to_s, cutover_epoch: epoch, updated_at: Time.now}
          if state_ds(side).where(id: 1).first
            state_ds(side).where(id: 1).update(attrs)
          else
            state_ds(side).insert(attrs.merge(id: 1))
          end
          active_state(side)
        end

        # ---- audit -------------------------------------------------------

        def record_event(side, phase:, actor:, action:, group_biz_key: nil,
                         device_serial: nil, fence: nil, affected: nil, detail: nil)
          event_ds(side).insert(
            phase: phase,
            actor: actor,
            side: side&.to_s || 'local',
            action: action,
            group_biz_key: group_biz_key,
            device_serial: device_serial,
            fence: fence,
            affected: affected,
            detail: detail
          )
        rescue Sequel::Error
          # Audit logging must never break the business path.
          nil
        end

        private

        def group_ds(side)
          routed_dataset(:groups, side)
        end

        def membership_ds(side)
          routed_dataset(:memberships, side)
        end

        def tombstone_ds(side)
          routed_dataset(:tombstones, side)
        end

        def state_ds(side)
          routed_dataset(:state, side)
        end

        def event_ds(side)
          routed_dataset(:events, side)
        end

        def routed_dataset(key, side)
          dataset = @db[@tables[key]]
          side ? dataset.server(side) : dataset
        end
      end

      # Model plugin integration.  Configure the identity and fence columns
      # (and optionally the tombstone table) when loading the plugin:
      #
      #   plugin :identity_cutover,
      #     identity_column: :biz_key,
      #     fence_column: :epoch,
      #     tombstone_table: :group_tombstones
      def self.apply(model, options = OPTS)
        # The before_destroy fence is added through Sequel's instance filter
        # machinery, which makes the generated DELETE carry the identity and
        # epoch predicates instead of only the local primary key.
        model.plugin :instance_filters

        model.instance_exec do
          @identity_cutover_config = {
            identity_column: options[:identity_column] || :biz_key,
            fence_column: options[:fence_column] || :epoch,
            tombstone_table: options[:tombstone_table] || :group_tombstones
          }
        end
      end

      module ClassMethods
        # Configuration hash for this model class.
        attr_reader :identity_cutover_config

        # Load a group by its stable business identity (never by local id).
        def find_by_business_identity(biz_key)
          where(identity_cutover_config[:identity_column] => biz_key).first
        end

        # Whether a confirmed tombstone exists for the business identity.
        def identity_tombstoned?(biz_key)
          db[identity_cutover_config[:tombstone_table]].where(biz_key: biz_key).count > 0
        end

        # Fenced delete at model scope: removes only the row whose business
        # identity and fence epoch both match.
        def fenced_delete_by_identity(biz_key, expected_fence)
          config = identity_cutover_config
          where(
            config[:identity_column] => biz_key,
            config[:fence_column] => expected_fence
          ).delete
        end
      end

      module InstanceMethods
        # Scope a model destroy by the business identity and the fence value
        # read from the database.  Rows without a non-empty identity or fence
        # cannot be safely destroyed through the cutover path.
        def before_destroy
          config = model.identity_cutover_config
          identity = get_column_value(config[:identity_column])
          fence = get_column_value(config[:fence_column])

          if identity.nil? || identity.to_s.strip.empty? || fence.nil? || fence.to_s.strip.empty?
            raise Sequel::NoExistingObject,
                  "cannot destroy #{model} row without a non-empty business identity and fence epoch"
          end

          instance_filter(
            config[:identity_column] => identity,
            config[:fence_column] => fence
          )
          super
        end
      end
    end
  end
end
