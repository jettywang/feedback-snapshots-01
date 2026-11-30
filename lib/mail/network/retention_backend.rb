# encoding: utf-8
# frozen_string_literal: true

module Mail
  # 邮件留存后台 (mail retention backend).
  #
  # Workflow:
  # 1. Read-only search through the original retriever interface
  #    (EXAMINE, no writes on the mailbox).
  # 2. A specialist grants an Approval bound to the server, mailbox,
  #    UIDVALIDITY and the matched UIDs.
  # 3. Approved records are deleted over IMAP under a resumable ledger that
  #    distinguishes confirmed / not-yet-issued / unknown dispositions.
  #
  # If the mailbox generation (UIDVALIDITY) changes, the approval is stale:
  # the same UID numbers must never be applied to new mail, and disposal
  # needs a fresh search and approval. Expunging is scoped to the approved
  # UIDs (UID EXPUNGE) so mail flagged by other flows is left untouched.
  #
  # === Example
  #
  #   backend  = Mail::RetentionBackend.new(Mail::IMAP.new(settings))
  #   result   = backend.search(:mailbox => 'Archive', :keys => 'BEFORE 01-Jan-2020')
  #   approval = backend.approve(result, :uids => result.uids.first(2))
  #   backend.dispose(approval) # safe to re-call after an interrupted run
  #   backend.states(approval)  #=> { 1 => :confirmed, 2 => :unknown }
  #
  class RetentionBackend
    require 'net/imap' unless defined?(Net::IMAP)

    # Disposition states tracked by the ledger:
    STATE_PENDING   = :pending   # 尚未发出: delete not issued yet
    STATE_UNKNOWN   = :unknown   # 结果未确认: issued, confirmation not received
    STATE_CONFIRMED = :confirmed # 已确认处置: delete confirmed by the server

    # Raised when the mailbox generation (UIDVALIDITY) no longer matches the
    # approval: the approval is stale and disposal must be re-approved.
    class StaleGenerationError < StandardError; end

    # Raised when an approval is used outside its bound scope (a different
    # server, or UIDs that were not part of the search result).
    class ApprovalScopeError < StandardError; end

    # Result of a read-only search; the approval scope derives from it.
    class SearchResult
      attr_reader :server, :mailbox, :uidvalidity, :uids, :messages

      def initialize(server:, mailbox:, uidvalidity:, uids:, messages:)
        @server      = server
        @mailbox     = mailbox
        @uidvalidity = uidvalidity
        @uids        = uids.freeze
        @messages    = messages.freeze
      end
    end

    # Specialist approval: binds server, mailbox, UIDVALIDITY and hit UIDs.
    class Approval
      attr_reader :server, :mailbox, :uidvalidity, :uids

      def initialize(server:, mailbox:, uidvalidity:, uids:)
        @server      = server
        @mailbox     = mailbox
        @uidvalidity = uidvalidity
        @uids        = uids.map(&:to_i).uniq.sort.freeze
      end

      def include?(uid)
        uids.include?(uid.to_i)
      end
    end

    attr_reader :retriever

    def initialize(retriever)
      @retriever = retriever
      @ledgers   = {}
    end

    # Identity of the server this backend disposes on; approvals bind to it.
    def server_identity
      "#{retriever.settings[:address]}:#{retriever.settings[:port]}"
    end

    # Read-only search through the original retriever interface. Uses
    # EXAMINE and performs no writes on the mailbox.
    def search(mailbox: 'INBOX', keys: 'ALL')
      uids        = []
      messages    = []
      uidvalidity = nil

      retriever.find(:mailbox => mailbox, :keys => keys, :count => :all, :read_only => true) do |message, imap, uid|
        uidvalidity ||= self.class.uidvalidity_of(imap)
        uids     << uid
        messages << message
      end

      SearchResult.new(:server => server_identity, :mailbox => mailbox,
                       :uidvalidity => uidvalidity, :uids => uids, :messages => messages)
    end

    # Grant a specialist approval for a subset of the search hits.
    def approve(result, uids:)
      granted = uids.map(&:to_i)
      outside = granted - result.uids
      unless outside.empty?
        raise ApprovalScopeError, "UIDs #{outside.inspect} were not part of this search result"
      end
      Approval.new(:server => result.server, :mailbox => result.mailbox,
                   :uidvalidity => result.uidvalidity, :uids => granted)
    end

    # The three-state ledger for an approval: { uid => state }.
    def states(approval)
      ledger_for(approval).dup
    end

    # Dispose the approved records. Safe to re-call after an interrupted
    # run: confirmed UIDs are skipped, unknown ones are read back first,
    # pending ones are (re-)issued. Raises StaleGenerationError when the
    # mailbox generation changed since approval.
    def dispose(approval)
      ensure_scope!(approval)
      ledger = ledger_for(approval)

      begin
        retriever.connection do |imap|
          imap.select(approval.mailbox)
          current = self.class.uidvalidity_of(imap)
          if current != approval.uidvalidity
            raise StaleGenerationError,
                  "mailbox generation changed (approved #{approval.uidvalidity.inspect}, " \
                  "current #{current.inspect}); re-approval required"
          end

          reconcile(imap, approval, ledger)

          approval.uids.each do |uid|
            next if ledger[uid] == STATE_CONFIRMED
            ledger[uid] = STATE_UNKNOWN
            imap.uid_store(uid, '+FLAGS', [Net::IMAP::DELETED])
            ledger[uid] = STATE_CONFIRMED
          end

          # Scoped expunge: approved UIDs only, never mail flagged by other flows.
          imap.uid_expunge(approval.uids)
        end
      rescue *connection_errors
        # Connection lost mid-run: the ledger keeps the three states and the
        # next call resumes safely within the same generation.
      end

      ledger.dup
    end

    # UIDVALIDITY reported for the currently selected mailbox.
    def self.uidvalidity_of(imap)
      responses = imap.responses
      values = responses && responses['UIDVALIDITY']
      values && values.last
    end

    private

    def ensure_scope!(approval)
      unless approval.server == server_identity
        raise ApprovalScopeError,
              "approval is bound to #{approval.server.inspect}, not #{server_identity.inspect}"
      end
    end

    def ledger_for(approval)
      @ledgers[approval] ||= approval.uids.map { |uid| [uid, STATE_PENDING] }.to_h
    end

    # Read back unknown dispositions: a UID already gone or already flagged
    # \Deleted is confirmed; otherwise it falls back to pending for re-issue.
    def reconcile(imap, approval, ledger)
      approval.uids.each do |uid|
        next unless ledger[uid] == STATE_UNKNOWN
        fetched = imap.uid_fetch(uid, ['FLAGS']) || []
        if fetched.empty?
          ledger[uid] = STATE_CONFIRMED
        else
          flags = Array(fetched.first.attr['FLAGS'])
          ledger[uid] = flags.any? { |flag| flag.to_s.casecmp('deleted').zero? } ? STATE_CONFIRMED : STATE_PENDING
        end
      end
    end

    def connection_errors
      errors = [IOError, SystemCallError]
      errors << Net::IMAP::Error if defined?(Net::IMAP::Error)
      errors
    end
  end
end
