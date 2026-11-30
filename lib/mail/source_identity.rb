# encoding: utf-8
# frozen_string_literal: true

module Mail
  # SourceIdentity records where a retrieved message came from.
  #
  # A Message-ID is assigned by the author (or by the sending side) and is not
  # proof that two mailbox entries are the same delivery.  Mailboxes also expose
  # server-side identifiers while a message is being retrieved.  This class keeps
  # those two kinds of evidence separate:
  #
  # * +message.message_id+ is a header field.
  # * +message.source_identity+ is retrieval metadata, stored outside the header.
  #
  # The identifiers available depend on the protocol:
  #
  # IMAP
  #   +server+, +account+, +mailbox+, +uidvalidity+ and +uid+ form a stable
  #   tuple.  RFC 3501 requires a UID to remain stable while the UIDVALIDITY
  #   value remains unchanged.  A UID without a UIDVALIDITY cannot be compared
  #   with another IMAP session.
  #
  # POP3
  #   +server+, +account+ and +uidl+ identify a message in a maildrop.  A POP3
  #   message number is only meaningful for the lifetime of a session, so it is
  #   retained as evidence but is not used as a cross-session identity.
  #
  # Instances with missing persistence information are deliberately not made
  # equal to anything else.  Callers can inspect #missing_fields and #durability
  # instead of silently merging an uncertain receipt with another one.
  class SourceIdentity
    PERSISTENT = :persistent
    SESSION = :session
    INCOMPLETE = :incomplete

    KNOWN_FIELDS = %i[
      protocol server port account mailbox mailbox_wire uidvalidity uid
      uidl message_number session_id extra
    ].freeze

    attr_reader :protocol, :server, :port, :account, :mailbox, :mailbox_wire,
                :uidvalidity, :uid, :uidl, :message_number, :session_id, :extra

    def initialize(attributes = {})
      attributes = attributes.to_h if attributes.is_a?(SourceIdentity)
      attributes = {} if attributes.nil?
      attributes = attributes.to_h if attributes.respond_to?(:to_h) && !attributes.is_a?(Hash)
      unknown = attributes.keys.map(&:to_sym) - KNOWN_FIELDS
      unless unknown.empty?
        raise ArgumentError, "Unknown source identity field(s): #{unknown.map(&:inspect).join(', ')}"
      end
      attributes = attributes.each_with_object({}) do |(key, value), normalized|
        normalized[key.to_sym] = value
      end

      @protocol = normalize_protocol(attributes[:protocol])
      @server = preserve(attributes[:server])
      @port = attributes[:port].nil? || attributes[:port] == '' ? nil : attributes[:port]
      @account = preserve(attributes[:account])
      @mailbox = preserve(attributes[:mailbox])
      @mailbox_wire = preserve(attributes[:mailbox_wire])
      @uidvalidity = preserve(attributes[:uidvalidity])
      @uid = preserve(attributes[:uid])
      @uidl = preserve(attributes[:uidl])
      @message_number = preserve(attributes[:message_number])
      @session_id = preserve(attributes[:session_id])
      @extra = (attributes[:extra] || {}).each_with_object({}) { |(key, value), hash| hash[key.to_sym] = preserve(value) }.freeze

      freeze
    end

    # A delivery identity is persistent only when the protocol supplies all the
    # pieces needed to compare two independent retrieval sessions.
    def persistent?
      return false if blank?(protocol) || blank?(server) || blank?(account)

      case protocol
      when :imap
        !blank?(mailbox) && !blank?(uidvalidity) && !blank?(uid)
      when :pop3
        !blank?(uidl)
      else
        !blank?(persistence_token) && !blank?(server_id)
      end
    end

    # A session-scoped identity can locate a message in the session that
    # produced it, but it must not be treated as a durable receipt.
    def session_scoped?
      !persistent? && !blank?(session_id) && (!blank?(server_id) || !blank?(persistence_token))
    end

    def incomplete?
      !persistent? && !session_scoped?
    end

    def durability
      return PERSISTENT if persistent?
      return SESSION if session_scoped?
      INCOMPLETE
    end

    def weak?
      !persistent?
    end

    def complete?
      missing_fields.empty?
    end

    # The server-assigned identifier.  This is a UID for IMAP and a message
    # number for POP3.
    def server_id
      case protocol
      when :imap
        uid
      when :pop3
        message_number
      else
        uid || message_number
      end
    end

    # The protocol's persistence token: UIDVALIDITY for IMAP and UIDL for POP3.
    def persistence_token
      case protocol
      when :imap
        uidvalidity
      when :pop3
        uidl
      else
        uidvalidity || uidl
      end
    end

    def missing_fields
      missing = []
      missing << :protocol if blank?(protocol)
      missing << :server if blank?(server)
      missing << :account if blank?(account)

      case protocol
      when :imap
        missing << :mailbox if blank?(mailbox)
        missing << :uidvalidity if blank?(uidvalidity)
        missing << :uid if blank?(uid)
      when :pop3
        missing << :uidl if blank?(uidl)
      else
        missing << :persistence_token if blank?(persistence_token)
        missing << :server_id if blank?(server_id)
      end

      missing
    end

    # Two identities are equivalent only when the protocol confirms that they
    # refer to the same mailbox entry.  Header Message-IDs are never consulted.
    def equivalent?(other)
      return true if equal?(other)
      return false unless other.is_a?(SourceIdentity)

      own_key = comparison_key
      other_key = other.comparison_key
      !own_key.nil? && own_key == other_key
    end

    alias == equivalent?
    alias eql? equivalent?

    # Two incomplete identities are equal only when they are the same object.
    # #hash must follow #eql? so Hash lookups do not collide.
    def hash
      key = comparison_key
      key ? key.hash : object_id.hash
    end

    def canonical_key
      return nil unless persistent?

      case protocol
      when :imap
        [:imap, server_key, port_key, account, mailbox_key, token_key(uidvalidity), token_key(uid)]
      when :pop3
        [:pop3, server_key, port_key, account, token_key(uidl)]
      else
        [protocol, server_key, port_key, account, mailbox_key, token_key(persistence_token), token_key(server_id)]
      end
    end

    # Key used for grouping.  Session-scoped identities are compared only
    # within the session that produced them; incomplete identities never match.
    def comparison_key
      if persistent?
        canonical_key
      elsif session_scoped?
        session_key
      end
    end

    # Identifies the mailbox generation that produced the receipt.  Returns nil
    # when the protocol cannot prove a durable generation.
    def mailbox_generation
      return nil unless persistent?

      case protocol
      when :imap
        [server_key, port_key, account, mailbox_key, token_key(uidvalidity)]
      when :pop3
        [server_key, port_key, account]
      end
    end

    # True when both receipts carry enough evidence to make a comparison.
    # This does not imply equivalence; it only says aggregation is meaningful.
    def comparable_with?(other)
      return false unless other.is_a?(SourceIdentity)

      !comparison_key.nil? && !other.comparison_key.nil? && protocol == other.protocol
    end

    def session_key
      [:session, protocol, server_key, port_key, account, mailbox_key, session_id, token_key(server_id), token_key(persistence_token)]
    end

    def [](key)
      to_h[key.to_sym]
    end

    # Only the fields accepted by #initialize are returned here, so the hash
    # can be used to rebuild an equivalent identity.
    def to_h
      {
        protocol: protocol,
        server: server,
        port: port,
        account: account,
        mailbox: mailbox,
        mailbox_wire: mailbox_wire,
        uidvalidity: uidvalidity,
        uid: uid,
        uidl: uidl,
        message_number: message_number,
        session_id: session_id
      }.merge(extra)
    end

    # Derived values are available separately so they don't break round trips.
    def to_summary
      to_h.merge(durability: durability, missing_fields: missing_fields)
    end

    # Human-readable locator suitable for a review log.  It deliberately keeps
    # the Message-ID out of the string; callers should display both when
    # investigating duplicate declarations.
    def locator
      case protocol
      when :imap
        authority = authority_string
        path = mailbox.nil? ? '' : "/#{escape_path(mailbox)}"
        query = []
        query << "ACCOUNT=#{escape_query(account)}" unless blank?(account)
        query << "UIDVALIDITY=#{escape_query(uidvalidity)}" unless blank?(uidvalidity)
        query << "UID=#{escape_query(uid)}" unless blank?(uid)
        query << "SESSION=#{escape_query(session_id)}" unless blank?(session_id)
        "imap://#{authority}#{path}#{query.empty? ? '' : "?#{query.join('&')}"}"
      when :pop3
        authority = authority_string
        query = []
        query << "ACCOUNT=#{escape_query(account)}" unless blank?(account)
        query << "UIDL=#{escape_query(uidl)}" unless blank?(uidl)
        query << "MESSAGE=#{escape_query(message_number)}" unless blank?(message_number)
        query << "SESSION=#{escape_query(session_id)}" unless blank?(session_id)
        "pop3://#{authority}/#{query.empty? ? '' : "?#{query.join('&')}"}"
      else
        fields = []
        fields << "protocol=#{protocol}" if protocol
        fields << "server=#{server}" if server
        fields << "port=#{port}" if port
        fields << "account=#{account}" if account
        fields << "mailbox=#{mailbox}" if mailbox
        fields << "id=#{server_id}" if server_id
        fields << "token=#{persistence_token}" if persistence_token
        fields << "session=#{session_id}" if session_id
        fields.empty? ? 'receipt=unknown' : fields.join(' ')
      end
    end

    def to_s
      locator
    end

    def to_str
      locator
    end

    def inspect
      "#<#{self.class} #{locator} durability=#{durability} missing=#{missing_fields.inspect}>"
    end

    class << self
      # Group messages that are confirmed to be the same delivery instance.
      # Messages without a comparison key always remain in their own group.
      def aggregate(messages)
        groups = []
        owners = {}
        Array(messages).each do |message|
          identity = identity_for(message)
          key = identity && identity.comparison_key
          if key && owners.key?(key)
            groups[owners[key]] << message
          else
            owners[key] = groups.size if key
            groups << [message]
          end
        end
        groups
      end

      alias group aggregate

      def duplicates(messages)
        aggregate(messages).select { |group| group.size > 1 }
      end

      # Produce a review-friendly report.  Each line contains both the header
      # Message-ID (if any) and the receipt locator, so an operator can tell
      # duplicate declarations apart from duplicate mailbox entries.
      def review(messages)
        messages = Array(messages)
        grouped_by_id = messages.group_by { |message| message.respond_to?(:message_id) ? message.message_id : nil }

        lines = ["receipt review: messages=#{messages.size}"]
        grouped_by_id.each do |message_id, group_messages|
          receipt_groups = aggregate(group_messages)
          lines << "Message-ID: #{message_id || '(none)'} messages=#{group_messages.size} receipt_groups=#{receipt_groups.size}"
          group_messages.each_with_index do |message, index|
            identity = identity_for(message)
            if identity
              lines << "  [#{index + 1}] #{identity.locator} durability=#{identity.durability} missing=#{identity.missing_fields.inspect}"
            else
              lines << "  [#{index + 1}] receipt=unknown durability=#{INCOMPLETE} missing=[:source_identity]"
            end
          end
        end
        lines.join("\n")
      end

      alias report review
      alias summarize review
      alias summary review

      private

      def identity_for(message)
        if message.is_a?(SourceIdentity)
          message
        elsif message.respond_to?(:source_identity)
          message.source_identity
        end
      end
    end

    private

    def normalize_protocol(value)
      return nil if blank?(value)
      value.to_s.downcase.to_sym
    end

    def preserve(value)
      value
    end

    def token_key(value)
      blank?(value) ? nil : value.to_s
    end

    def server_key
      blank?(server) ? nil : server.to_s.downcase
    end

    def port_key
      blank?(port) ? nil : port.to_s
    end

    def mailbox_key
      blank?(mailbox) ? nil : mailbox.to_s
    end

    def authority_string
      host = server.to_s
      blank?(port) ? host : "#{host}:#{port}"
    end

    def escape_path(value)
      value.to_s.gsub(/[^A-Za-z0-9._~-]/) { |char| format('%%%02X', char.ord) }
    end

    def escape_query(value)
      value.to_s.gsub(/[^A-Za-z0-9._~-]/) { |char| format('%%%02X', char.ord) }
    end

    def blank?(value)
      value.nil? || (value.respond_to?(:empty?) && value.empty?)
    end
  end

  # Aliases for the vocabulary used by different callers.  The canonical name
  # is SourceIdentity; these all refer to the same immutable object.
  ReceiptIdentity = SourceIdentity unless const_defined?(:ReceiptIdentity, false)
  DeliveryIdentity = SourceIdentity unless const_defined?(:DeliveryIdentity, false)
  ReceivedIdentity = SourceIdentity unless const_defined?(:ReceivedIdentity, false)
end
