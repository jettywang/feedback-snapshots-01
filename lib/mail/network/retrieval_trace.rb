# encoding: utf-8
# frozen_string_literal: true

module Mail
  # Records how a batch retrieval selected its messages so that an audit can
  # tell which server-side range was inspected, in which order, and which
  # messages were actually read.
  #
  # A trace never infers headers for a message that was not fetched.  Entries
  # exist only for messages that were parsed (or for which reading failed);
  # everything else is reported as unobserved.
  class RetrievalTrace
    class Entry
      attr_reader :position, :server_id, :status, :message_id, :date, :subject, :error

      def initialize(position:, server_id:, status:, message_id: nil, date: nil, subject: nil, error: nil)
        @position = position
        @server_id = server_id
        @status = status
        @message_id = message_id
        @date = date
        @subject = subject
        @error = error
      end

      def read?
        status == :read
      end

      def failed?
        status == :failed
      end

      def to_h
        {
          :position => position,
          :server_id => server_id,
          :status => status,
          :message_id => message_id,
          :date => date,
          :subject => subject,
          :error => error
        }
      end
    end

    attr_accessor :source
    attr_reader :request, :basis, :server_ids, :selected_ids, :window,
                :entries, :error, :started_at, :finished_at

    def initialize(source = nil)
      @source = source
      @request = {}
      @basis = nil
      @server_ids = []
      @selected_ids = []
      @window = nil
      @entries = []
      @error = nil
      @started_at = Time.now.utc
      @finished_at = nil
    end

    def record_request(values)
      @request = values.reject { |_, value| value.nil? }
      self
    end

    def record_scan(basis:, ids:)
      @basis = basis
      @server_ids = ids.map { |id| id }
      self
    end

    def record_selection(ids:, window: nil)
      @selected_ids = ids.map { |id| id }
      @window = window
      self
    end

    def record_read(position:, server_id:, message: nil)
      @entries << Entry.new(
        :position => position,
        :server_id => server_id,
        :status => :read,
        :message_id => safe { message && message.message_id },
        :date => safe { message && message.date && message.date.iso8601 },
        :subject => safe { message && message.subject }
      )
      self
    end

    def record_failure(position:, server_id:, error:)
      return self if read?(server_id)

      @entries << Entry.new(
        :position => position,
        :server_id => server_id,
        :status => :failed,
        :error => "#{error.class}: #{error.message}"
      )
      self
    end

    def record_error(error)
      @error = error
      self
    end

    def finish!
      @finished_at = Time.now.utc
      self
    end

    def read?(server_id)
      @entries.any? { |entry| entry.server_id == server_id && entry.read? }
    end

    def read_entries
      @entries.select(&:read?)
    end

    def read_count
      read_entries.size
    end

    def selected_count
      selected_ids.size
    end

    def failed_ids
      @entries.select(&:failed?).map(&:server_id)
    end

    def unread_selected_ids
      selected_ids - read_entries.map(&:server_id)
    end

    def unselected_ids
      server_ids - selected_ids
    end

    # Every server-side message for which no headers were observed, either
    # because it fell outside the selection window or because reading it
    # failed before a message could be parsed.
    def unobserved_ids
      server_ids - read_entries.map(&:server_id)
    end

    def status
      return :empty if selected_ids.empty?

      if error
        return :failed if read_count.zero?
        return :partial if read_count < selected_count

        :errored
      else
        read_count == selected_count ? :complete : :partial
      end
    end

    def complete?
      status == :complete
    end

    def duration
      (finished_at || Time.now.utc) - started_at
    end

    def to_h
      {
        :source => source && source.to_s,
        :request => request.dup,
        :server_order => {
          :basis => basis && basis.to_s,
          :direction => :ascending,
          :total => server_ids.size,
          :ids => server_ids
        },
        :selection => {
          :ids => selected_ids,
          :count => selected_count,
          :window => window_description,
          :reason => selection_reason
        },
        :read => {
          :count => read_count,
          :ids => read_entries.map(&:server_id),
          :messages => entries.map(&:to_h)
        },
        :status => status,
        :complete => complete?,
        :failed_ids => failed_ids,
        :unread_selected_ids => unread_selected_ids,
        :unselected_ids => unselected_ids,
        :unobserved_ids => unobserved_ids,
        :error => error && { :class => error.class.name, :message => error.message },
        :caveats => caveats
      }
    end

    def summary
      lines = []
      lines << "Retrieval source: #{source || 'unknown'}"
      lines << "Query: #{request_description}"
      lines << "Server order: #{basis_description}"
      lines << "Selection: #{selection_reason}"
      lines << "Read: #{read_count} of #{selected_count} selected message(s)#{read_ids_description}"

      if error
        lines << "Local error: #{error.class}: #{error.message}"
      end

      if unread_selected_ids.any?
        lines << "Selected but not read: #{unread_selected_ids.inspect} (unknown, not asserted)"
      end

      if unselected_ids.any?
        lines << "Outside selection: #{unselected_ids.size} message(s) not fetched: #{unselected_ids.inspect} (unknown, not asserted)"
      end

      lines << "Confirmable scope: #{confirmable_scope}"
      lines << "Caveats: #{caveats.join(' ')}"
      lines << "Status: #{status}"
      lines.join("\n")
    end

    private

    def safe
      yield
    rescue StandardError
      nil
    end

    def window_description
      return nil unless window

      {
        :first_position => window.begin,
        :last_position => window.end - 1,
        :size => window.size,
        :one_based => "#{(window.begin + 1)}..#{window.end}"
      }
    end

    def count_description
      request[:count] == :all ? 'all' : request[:count].to_i
    end

    def request_description
      parts = []
      parts << "what=#{request[:what]}" if request[:what]
      parts << "order=#{request[:order]}" if request[:order]
      parts << "count=#{request[:count]}" if request[:count]
      parts << "mailbox=#{request[:mailbox]}" if request[:mailbox]
      parts << "keys=#{request[:keys]}" if request[:keys]
      parts << "delete_after_find=#{request[:delete_after_find]}" unless request[:delete_after_find].nil?
      parts.join(', ')
    end

    def basis_description
      name = basis || :server_sequence
      "#{name} ascending, #{server_ids.size} message(s)"
    end

    def selection_reason
      return 'no messages existed on the server' if server_ids.empty?
      return 'selection produced no messages' if selected_ids.empty?

      if window
        "requested #{request[:what] || 'first'} #{count_description} of #{server_ids.size} " \
          "by #{basis || :server_sequence} order; selected ascending positions " \
          "#{window.begin + 1}..#{window.end} (#{selected_count} message(s))"
      else
        "selected #{selected_count} of #{server_ids.size} by #{basis || :server_sequence} order"
      end
    end

    def read_ids_description
      return '' if read_entries.empty?

      " ids=#{read_entries.map(&:server_id).inspect}"
    end

    def confirmable_scope
      if complete?
        "all #{read_count} selected message(s) were read; only headers of those messages are asserted"
      elsif read_count.zero?
        'no message was read; only the server-side listing and the attempted selection are known'
      else
        "only the #{read_count} read message(s) #{read_entries.map(&:server_id).inspect} are confirmed; " \
          "#{unread_selected_ids.size} selected and #{unselected_ids.size} unselected message(s) remain unobserved"
      end
    end

    def caveats
      list = []
      list << 'Ordering and selection follow the server sequence; Date headers are metadata and are not used to sort.'
      list << 'Equal Date headers do not establish relative order; only the server sequence does.'
      list << 'No conclusion is drawn about messages that were not fetched.' if unobserved_ids.any?
      list << 'Dates and identifiers are reported only for messages that were actually parsed.' if read_count.positive?
      list
    end
  end
end
