# frozen_string_literal: true

require 'listen/audit'

module Listen
  class QueueOptimizer
    class Config
      def initialize(adapter_class, silencer)
        @adapter_class = adapter_class
        @silencer = silencer
      end

      def exist?(path)
        Pathname(path).exist?
      end

      def silenced?(path, type)
        @silencer.silenced?(path, type)
      end

      def debug(*args, &block)
        Listen.logger.debug(*args, &block)
      end
    end

    def smoosh_changes(changes)
      squashed, _audit = smoosh_changes_with_audit(changes)
      squashed
    end

    # Same merging as {#smoosh_changes} but additionally returns the
    # {Listen::Audit} holding the evidence behind every entry of the final
    # change lists.
    #
    # @return [Array(Hash, Listen::Audit)] the deduplicated change hash and the
    #   audit facts explaining it
    def smoosh_changes_with_audit(changes, audit = nil)
      # TODO: adapter could be nil at this point (shutdown)
      cookies = changes.group_by do |_, _, _, _, options|
        (options || {})[:cookie]
      end
      reinterpreted, rules = _reinterpret_related_changes(cookies)
      audit ||= Listen::Audit.new
      _squash_changes(reinterpreted, changes, rules, audit, cookies)
    end

    def initialize(config)
      @config = config
    end

    private

    attr_reader :config

    # groups changes into the expected structure expected by
    # clients
    def _squash_changes(changes, raw_changes = nil, rules = {}, audit = nil,
                        cookies = nil)
      # We combine here for backward compatibility
      # Newer clients should receive dir and path separately
      changes = changes.map { |change, dir, path| [change, dir + path] }

      actions = changes.group_by(&:last).map do |path, action_list|
        [_logical_action_for(path, action_list.map(&:first)), path.to_s]
      end

      config.debug("listen: raw changes: #{actions.inspect}")

      { modified: [], added: [], removed: [] }.tap do |squashed|
        actions.each do |type, path|
          next if type.nil?

          squashed[type] << path
          _record_audit_fact(audit, type, path, raw_changes, rules, cookies)
        end
        config.debug("listen: final changes: #{squashed.inspect}")
      end.then { |squashed| [squashed, audit] }
    end

    def _record_audit_fact(audit, type, path, raw_changes, rules, cookies)
      return unless audit

      events = _evidence_for(path, raw_changes, cookies)
      audit.record(
        change: type,
        path: path,
        events: events,
        basis: _basis_for(type, events, rules[path]),
        rule: rules[path]
      )
    end

    # The raw events are the only hard evidence. A conclusion is event based
    # when the surviving events themselves describe the change; when an
    # add/remove pair cancels out, an editor rename produced no :modified
    # event, or only an existence check decided the outcome, it is flagged as
    # existence based because the event stream alone is ambiguous.
    def _basis_for(change, events, rule)
      raw_changes = events.map { |event| event[:change] }

      return :existence if %i[editor_rename add_remove_pair].include?(rule)

      event_proven =
        case change
        when :removed
          raw_changes.include?(:removed) && !raw_changes.include?(:added)
        when :added
          raw_changes.include?(:added) && !raw_changes.include?(:removed)
        when :modified
          raw_changes.include?(:modified)
        else
          false
        end
      event_proven ? :event_sequence : :existence
    end

    def _evidence_for(path, raw_changes, cookies)
      return [] unless raw_changes

      matching = raw_changes.each_with_index.map do |(type, change, dir, rel_path, options), index|
        next unless _evidence?(path, dir, rel_path, options, cookies)

        {
          sequence: index,
          type: type,
          change: change,
          dir: dir.to_s,
          path: rel_path,
          silenced: config.silenced?(Pathname(rel_path), type)
        }
      end
      matching.compact
    end

    # An event is evidence when it touches the path directly, or when it is
    # part of the same move cookie (e.g. the silenced moved_from half of an
    # editor rename) so the full pairing is preserved.
    def _evidence?(path, dir, rel_path, options, cookies)
      return true if (dir + rel_path).to_s == path

      cookie = (options || {})[:cookie]
      return false unless cookie && cookies

      cookies.fetch(cookie, []).any? do |_, _, other_dir, other_rel, _|
        (other_dir + other_rel).to_s == path
      end
    end

    def _logical_action_for(path, actions)
      actions << :added if actions.delete(:moved_to)
      actions << :removed if actions.delete(:moved_from)

      modified = actions.find { |x| x == :modified }
      _calculate_add_remove_difference(actions, path, modified)
    end

    def _calculate_add_remove_difference(actions, path, default_if_exists)
      added = actions.count { |x| x == :added }
      removed = actions.count { |x| x == :removed }
      diff = added - removed

      # TODO: avoid checking if path exists and instead assume the events are
      # in order (if last is :removed, it doesn't exist, etc.)
      if config.exist?(path)
        if diff > 0
          :added
        elsif diff.zero? && added > 0
          :modified
        else
          default_if_exists
        end
      else
        diff < 0 ? :removed : nil
      end
    end

    # remove extraneous rb-inotify events, keeping them only if it's a possible
    # editor rename() call (e.g. Kate and Sublime)
    #
    # Returns the reinterpreted changes and a +rules+ hash keyed by final path
    # describing why a burst of events collapsed the way it did.
    def _reinterpret_related_changes(cookies)
      table = { moved_to: :added, moved_from: :removed }
      rules = {}
      reinterpreted = cookies.flat_map do |_, changes|
        if (editor_modified = editor_modified?(changes))
          _editor_rename_changes(editor_modified, rules)
        else
          _reinterpret_cookie(changes, table, rules)
        end
      end
      [reinterpreted, rules]
    end

    def _editor_rename_changes(editor_modified, rules)
      to_dir, to = editor_modified
      rules[(to_dir + to).to_s] = :editor_rename
      [[:modified, to_dir, to]]
    end

    def _reinterpret_cookie(changes, table, rules)
      not_silenced = changes.reject do |type, _, _, path, _|
        config.silenced?(Pathname(path), type)
      end
      not_silenced.map do |_, change, dir, path, _|
        normalized = table.fetch(change, change)
        _tag_pair_rule(rules, dir, path, normalized)
        [normalized, dir, path]
      end
    end

    def _tag_pair_rule(rules, dir, path, normalized)
      return unless %i[added removed].include?(normalized)

      key = (dir + path).to_s
      rules[key] = rules.key?(key) ? :add_remove_pair : normalized
    end

    def editor_modified?(changes)
      return unless changes.size == 2

      from_type = from = nil
      to_type = to_dir = to = nil

      changes.each do |data|
        case data[1]
        when :moved_from
          from_type, _from_change, _, from, = data
        when :moved_to
          to_type, _to_change, to_dir, to, = data
        end
      end

      # Expect an ignored moved_from and non-ignored moved_to
      # to qualify as an "editor modify"
      if from && to && config.silenced?(Pathname(from), from_type) && !config.silenced?(Pathname(to), to_type)
        [to_dir, to]
      end
    end
  end
end
