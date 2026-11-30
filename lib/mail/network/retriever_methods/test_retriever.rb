# encoding: utf-8
# frozen_string_literal: true

module Mail

  class TestRetriever < Retriever

    def self.emails
      @@emails
    end

    def self.emails=(val)
      @@emails = val
    end

    def initialize(values)
      @@emails = []
    end

    def find(options = nil, &block)
      options = options ? Hash[options] : {}
      options[:count] ||= :all
      options[:order] ||= :asc
      options[:what] ||= :first
      trace = options[:trace]
      total = @@emails.size

      if trace
        trace.record_request(options.reject { |key, _| key == :trace })
        trace.record_scan(:basis => :local_sequence, :ids => (0...total).to_a)
      end

      emails_index = (0...@@emails.size).to_a
      emails_index.reverse! if options[:what] == :last
      emails_index = case count = options[:count]
        when :all then emails_index
        when Integer then emails_index[0, count]
        else
          raise 'Invalid count option value: ' + count.inspect
        end
      if options[:what] == :last && options[:order] == :asc || options[:what] == :first && options[:order] == :desc
        emails_index.reverse!
      end

      if trace
        trace.record_selection(
          :ids => emails_index,
          :window => selection_window(total, emails_index.size, options)
        )
      end

      emails_index.each { |idx| @@emails[idx].mark_for_delete = true } if options[:delete_after_find]
      emails = emails_index.map { |idx| @@emails[idx] }
      if trace
        emails.each_with_index do |email, offset|
          trace.record_read(:position => emails_index[offset], :server_id => emails_index[offset], :message => email)
        end
      end
      emails.each { |email| yield email } if block_given?
      @@emails.reject!(&:is_marked_for_delete?) if options[:delete_after_find]
      emails.size == 1 && options[:count] == 1 ? emails.first : emails
    end

    private

    def selection_window(server_size, selected_size, options)
      return nil if selected_size.zero? || server_size.zero?
      return (0...server_size) if selected_size == server_size

      if options[:what].to_sym == :last
        (server_size - selected_size)...server_size
      else
        0...selected_size
      end
    end

  end

end
