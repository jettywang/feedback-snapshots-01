# frozen_string_literal: true

require 'json'

# CapacityEval::PrefDatasets
#
# Builds two preference payloads that are *identical in UI-visible character
# count* (sum of Unicode characters across every string leaf, i.e. what a
# settings page would render / what a naive "max field length" rule sees) but
# differ sharply in:
#   * byte distribution  -> Group A is pure ASCII (1 byte/char in UTF-8),
#                           Group B is CJK-heavy (3 bytes/char in UTF-8);
#   * nesting structure  -> Group A is flat strings / arrays of strings /
#                           shallow hashes, Group B is a deep
#                           boards -> columns -> cards -> tags/assignees tree
#                           with many repeated keys.
#
# Every string leaf is generated to an exact character length so the total
# UI length is deterministic and identical between the two groups at the same
# target. All sizes are therefore reproducible across runs (crypto randomness
# only changes salt/IV/padding *content*, never the lengths measured here).

module CapacityEval
  module PrefDatasets
    KEY = 'rack.session'.freeze
    # Rack::Session::Cookie#write_session rejects (returns nil, no Set-Cookie)
    # when the encoded cookie value is strictly larger than 4096 - key.size.
    GATE_VALUE_LIMIT = 4096 - KEY.bytesize # => 4084 for the default key

    # Fixed 64-byte secret: required by Rack::Session::Encryptor V1 path
    # (the default :guess_version mode builds both V1 and V2) and accepted by
    # V2 (uses first 32 bytes). Local eval only, not a real secret.
    NEW_SECRET = ('0123456789abcdef' * 4).freeze # exactly 64 bytes
    LEGACY_SECRET = 'capacity-eval-legacy-hmac-secret'.freeze # 32 bytes, HMAC has no min length

    SID_LENGTH = 64 # sidbits=128 -> SecureRandom.hex(32) -> 64 hex chars

    META = {
      'schema_version' => 3,
      'theme' => 'dark',
      'ui_locale' => 'en-US',
      'client' => 'capacity-eval'
    }.freeze
    META_UI_CHARS = META.values.sum { |v| v.is_a?(String) ? v.each_char.count : 0 } # 4+5+13 = 22

    ASCII_UNIT = 'pref-ascii-token-0123456789-abcdefghijklmnopqrstuvwxyz-'
    CJK_UNIT = '中文偏好设置季度规划看板协同评审备注草稿正文标签负责人状态优先级更新时间模板'

    module_function

    # Sum of Unicode characters over all string leaves (UI-visible length).
    def ui_chars(value)
      case value
      when String then value.each_char.count
      when Hash then value.values.sum { |v| ui_chars(v) }
      when Array then value.sum { |v| ui_chars(v) }
      else 0
      end
    end

    # Sum of UTF-8 bytes over all string leaves.
    def utf8_bytes(value)
      case value
      when String then value.bytesize
      when Hash then value.values.sum { |v| utf8_bytes(v) }
      when Array then value.sum { |v| utf8_bytes(v) }
      else 0
      end
    end

    def exact_ascii(count)
      return +'' if count <= 0
      unit = ASCII_UNIT
      (unit * ((count / unit.length) + 1)).byteslice(0, count)
    end

    def exact_cjk(count)
      return +'' if count <= 0
      unit_chars = CJK_UNIT.each_char.to_a
      repeats = (count / unit_chars.length) + 1
      (unit_chars * repeats).first(count).join
    end

    # Split +total+ into +parts+ non-negative integer lengths summing exactly
    # to +total+ (largest-remainder style, deterministic).
    def distribute(total, parts)
      base = total / parts
      rem = total % parts
      Array.new(parts) { |i| base + (i < rem ? 1 : 0) }
    end

    # Allocate +u+ characters across fields with integer percentage weights
    # that must sum to 100. Returns an array of exact budgets summing to +u+.
    def allocate(u, percents)
      counts = percents.map { |p| u * p / 100 }
      leftover = u - counts.sum
      leftover.times { |i| counts[i % counts.length] += 1 }
      counts
    end

    # Set a leaf value at +path+ (String segments = hash keys, Integer
    # segments = array indices), creating containers as needed.
    def set_path(root, path, value)
      node = root
      path.each_with_index do |segment, index|
        last = index == path.length - 1
        if last
          node[segment] = value
        else
          child = node[segment]
          if child.nil?
            next_segment = path[index + 1]
            child = next_segment.is_a?(Integer) ? [] : {}
            node[segment] = child
          end
          node = child
        end
      end
      root
    end

    # Build either group at the requested total UI character count.
    # group: 'a' = flat ASCII, 'b' = nested CJK.
    def build(group, total_ui_chars)
      slot_budget = [total_ui_chars - META_UI_CHARS, 120].max
      budgets = allocate(slot_budget, [36, 24, 18, 14, 8]) # draft, recent, history, layout, rules

      root = META.dup
      case group
      when 'a' then build_flat_ascii(root, budgets)
      when 'b' then build_nested_cjk(root, budgets)
      else raise ArgumentError, "unknown group #{group.inspect}"
      end
      root
    end

    # Group A: shallow, ASCII-only, wide repetitive values.
    def build_flat_ascii(root, (b_draft, b_recent, b_history, b_layout, b_rules))
      root['draft_body'] = exact_ascii(b_draft)

      recent_lengths = distribute(b_recent, 10)
      root['recent_doc_ids'] = recent_lengths.each_with_index.map do |len, i|
        prefix = format('doc-%04d-', i)
        prefix + exact_ascii([len - prefix.length, 0].max)
      end

      history_lengths = distribute(b_history, 8)
      root['search_history'] = history_lengths.each_with_index.map do |len, i|
        prefix = format('query-%03d:', i)
        prefix + exact_ascii([len - prefix.length, 0].max)
      end

      layout = {}
      column_lengths = distribute(b_layout / 2, 12)
      layout['column_order'] = column_lengths.each_with_index.map do |len, i|
        prefix = format('col%02d_', i)
        prefix + exact_ascii([len - prefix.length, 0].max)
      end
      panel_lengths = distribute(b_layout - (b_layout / 2), 6)
      layout['panel_names'] = panel_lengths.each_with_index.map do |len, i|
        prefix = format('panel%d_', i)
        prefix + exact_ascii([len - prefix.length, 0].max)
      end
      root['workspace_layout'] = layout

      rule_lengths = distribute(b_rules, 8)
      rules = {}
      rule_lengths.each_with_index do |len, i|
        rules[format('rule_%02d', i)] = exact_ascii(len)
      end
      root['notification_rules'] = rules
      root
    end

    # Group B: same per-field character budgets, but CJK leaves (3 bytes/char)
    # inside a deep repeated tree with many structural keys.
    def build_nested_cjk(root, (b_draft, b_recent, b_history, b_layout, b_rules))
      root['draft_body'] = exact_cjk(b_draft)

      # recent_doc_ids: 6 document objects, each with an ascii id and three
      # CJK string leaves (title + two labels).
      recent_slots = []
      6.times do |d|
        recent_slots << [['recent_doc_ids', d, 'id'], :ascii]
        recent_slots << [['recent_doc_ids', d, 'title'], :cjk]
        recent_slots << [['recent_doc_ids', d, 'labels', 0], :cjk]
        recent_slots << [['recent_doc_ids', d, 'labels', 1], :cjk]
      end
      fill_slots(root, recent_slots, b_recent)

      # search_history: 6 query objects with nested filters.
      history_slots = []
      6.times do |q|
        history_slots << [['search_history', q, 'query'], :cjk]
        history_slots << [['search_history', q, 'filters', 'scope'], :cjk]
        history_slots << [['search_history', q, 'filters', 'hint'], :cjk]
      end
      fill_slots(root, history_slots, b_history)

      # workspace_layout: 2 boards x 3 columns x 4 cards, each card carrying
      # a title, two tags and an assignee {name, team}; plus board/column labels.
      layout_slots = []
      2.times do |b|
        layout_slots << [['workspace_layout', 'boards', b, 'title'], :cjk]
        3.times do |c|
          layout_slots << [['workspace_layout', 'boards', b, 'columns', c, 'label'], :cjk]
          4.times do |k|
            base = ['workspace_layout', 'boards', b, 'columns', c, 'cards', k]
            layout_slots << [base + ['title'], :cjk]
            layout_slots << [base + ['tags', 0], :cjk]
            layout_slots << [base + ['tags', 1], :cjk]
            layout_slots << [base + ['assignee', 'name'], :cjk]
            layout_slots << [base + ['assignee', 'team'], :cjk]
          end
        end
      end
      fill_slots(root, layout_slots, b_layout)

      # notification_rules: nested channel/digest structure.
      rule_slots = []
      4.times do |r|
        rule_slots << [['notification_rules', 'channels', r, 'channel'], :cjk]
        rule_slots << [['notification_rules', 'channels', r, 'template'], :cjk]
      end
      rule_slots << [['notification_rules', 'digest_text'], :cjk]
      fill_slots(root, rule_slots, b_rules)

      root
    end

    def fill_slots(root, slots, budget)
      lengths = distribute(budget, slots.size)
      slots.each_with_index do |(path, kind), i|
        value = kind == :cjk ? exact_cjk(lengths[i]) : exact_ascii(lengths[i])
        set_path(root, path, value)
      end
    end

    # A dedicated migration payload with one long flat note so the legacy
    # signed-token vs re-signed encrypted-token size delta can be tuned
    # precisely around the 4084 gate.
    def migration_payload(scale)
      unit = 'legacy-profile-note-0123456789-abcdefghijklmnopqrstuvwxyz-' # 58 chars
      {
        'version' => 7,
        'profile_note' => unit * scale,
        'saved_filters' => Array.new(6) { |i| format('filter_%02d_', i) + ('z' * 40) },
        'last_screen' => 'board-overview'
      }
    end

    # The full session hash as the legacy writer would have stored it:
    # Base64::Marshal coder output, then "<b64>--<HMAC-SHA1 hex>".
    def legacy_signed_cookie_value(session_hash, legacy_secret)
      b64 = Rack::Session::Cookie::Base64::Marshal.new.encode(session_hash)
      digest = OpenSSL::HMAC.hexdigest('SHA1', legacy_secret, b64)
      "#{b64}--#{digest}"
    end
  end
end
