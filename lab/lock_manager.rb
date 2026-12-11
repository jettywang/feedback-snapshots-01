# frozen_string_literal: true

require 'pg'

# A Que-style job lock manager, used to reproduce and fix the incident:
#
#   "Que releases the lock from another stage after a job finishes. As the
#    old database was nearing exit, a completion receipt had already appeared
#    while the release was still queued. After the switchover the
#    same-numbered lock on the new database suddenly disappeared, and two
#    clients then both saw execution success."
#
# Architecture being modelled (see lib/que/locker.rb in this repo):
#   * a Worker finishes a job and emits a completion receipt,
#   * a separate component (the locker's release loop, fed by Que's
#     ResultQueue) returns the advisory lock later, asynchronously.
#
# Between those two events the release sits in a queue. If the database
# connection is re-pointed to another PostgreSQL instance while releases are
# still queued (a dual-write cutover or rollback window), a stale release can
# be applied to the NEW database and drop the same-numbered session lock
# there, because pg_advisory_unlock() only takes a lock id and happily
# releases whatever lock with that id the *current* session holds.
#
# The fix is a fencing-token design:
#   * every (re)attach starts a new epoch;
#   * every lock acquisition is stamped with the epoch it was taken in and
#     the worker receives that token along with the job;
#   * the completion receipt carries the token back; the release loop only
#     issues pg_advisory_unlock() when the receipt's token matches the
#     current lock table entry -- stale receipts and late releases are
#     discarded instead of touching the new side's locks;
#   * re-attaching drops every queued release from previous epochs.
module LabLock
  Receipt = Struct.new(:job_id, :epoch, :side, keyword_init: true)

  class LockManager
    attr_reader :name, :mode, :epoch

    def initialize(name:, mode:, logger:)
      @name  = name
      @mode  = mode # :vulnerable or :fixed
      @log   = logger

      @mutex = Mutex.new
      @conn  = nil
      @side  = nil
      @epoch = 0

      # Local cache of advisory locks held by the current session:
      # job_id => epoch in which the lock was taken.
      @locks = {}

      # Releases queued by workers, drained later by the release loop.
      # This is Que's ResultQueue: receipts survive until the locker
      # processes them.
      @release_queue = []
    end

    def side
      @mutex.synchronize { @side }
    end

    def queued_releases
      @mutex.synchronize { @release_queue.size }
    end

    def held_locks
      @mutex.synchronize { @locks.dup }
    end

    # (Re)point this manager at a database connection. This is the cutover /
    # rollback moment: the process keeps running, but the session -- and
    # therefore every advisory lock the old session held -- is gone.
    def attach(conn, side)
      @mutex.synchronize do
        @conn = conn
        @side = side
        @epoch += 1

        # Locks are session-scoped: the previous session's locks died with
        # it, so the local lock cache must be rebuilt from scratch.
        @locks.clear

        if @mode == :fixed
          # FIX: every queued release belongs to a previous epoch, i.e. to
          # the old database/session. Those receipts must never be applied
          # to the new side, so they are discarded here. Releases that race
          # in after the attach are caught by the token check in
          # drain_releases.
          dropped = @release_queue.size
          @release_queue.clear
          log "attach side=#{side} epoch=#{@epoch}: dropped #{dropped} stale queued release(s)"
        else
          log "attach side=#{side} (vulnerable: keeps #{@release_queue.size} queued release(s) from the old side)"
        end
      end
    end

    # Takes the advisory lock. Returns the fencing token (the epoch the lock
    # was taken in) when acquired, false otherwise. The token must be handed
    # to the worker along with the job and presented again at finish time.
    def try_lock(job_id)
      @mutex.synchronize do
        return false if @locks.key?(job_id)

        got = @conn.exec_params(
          'SELECT pg_try_advisory_lock($1)', [job_id]
        ).getvalue(0, 0) == 't'

        if got
          @locks[job_id] = @epoch
          log "lock job=#{job_id} side=#{@side} epoch=#{@epoch}"
          return @epoch
        end
        false
      end
    end

    # Worker side: the job is done, the completion receipt exists -- and the
    # release is handed to the other stage (the release loop) via the queue.
    # The worker presents the fencing token it was given at dispatch time.
    def finish_job(job_id, token)
      @mutex.synchronize do
        receipt = Receipt.new(job_id: job_id, epoch: token, side: @side)
        @release_queue << receipt
        log "finish job=#{job_id} side=#{@side} token=#{token}: release queued"
        receipt
      end
    end

    # Locker side: the release loop. Returns an array of
    # [job_id, :released|:discarded_stale].
    def drain_releases
      outcomes = []

      loop do
        receipt, action = @mutex.synchronize do
          r = @release_queue.shift
          break unless r

          a =
            if @mode == :fixed &&
               (r.epoch != @epoch || @locks[r.job_id] != r.epoch)
              # FIX: a stale receipt or a late release carrying a token from
              # a previous epoch must not touch the new side's locks.
              :discarded_stale
            else
              @conn.exec_params(
                'SELECT pg_advisory_unlock($1)', [r.job_id]
              )
              @locks.delete(r.job_id)
              :released
            end

          [r, a]
        end
        break unless receipt

        log "#{action} job=#{receipt.job_id} token=#{receipt.epoch} current_epoch=#{epoch}"
        outcomes << [receipt.job_id, action]
      end

      outcomes
    end
  end
end
