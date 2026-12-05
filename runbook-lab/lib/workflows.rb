# frozen_string_literal: true

require_relative "pool_lab"

module PoolLab
  # The two report-job call classes and the integration conventions under test.
  #
  # Gates are plain PoolLab::Gate hooks used only to force the controlled
  # interleaving in the drills:
  #   hooks[:after_first]  -> opened by the task once its first lease is held
  #   hooks[:before_second]-> task blocks here until the choreographer releases it
  module Workflows
    module_function

    def step(ledger, task, pool, connection, step_name, detail = nil)
      ledger.record(:work_step, task: task, pool: pool.name, object_id: connection.id,
                                 step: step_name, detail: detail)
    end

    # Call class A: borrow the SOURCE pool first, then prepare and borrow the
    # WRITE pool while still holding the source lease (true nested nesting).
    def source_first_safe(task:, source:, write:, ledger:, hooks: {}, second_timeout: 0.25,
                          work_delay: 0.0)
      source.borrow(task: task) do |src|
        step(ledger, task, source, src, :source_read, "report-slice")
        src.query("report-slice")
        hooks[:after_first]&.open!
        hooks[:before_second]&.wait
        write.borrow(task: task, timeout: second_timeout) do |wrt|
          step(ledger, task, write, wrt, :write_prepare, "batch-1")
          wrt.prepare_write("batch-1")
          sleep(work_delay) if work_delay.positive?
          wrt.write_row("report-row-#{task}")
          step(ledger, task, write, wrt, :write_committed, "batch-1")
        end
      end
    end

    # Call class B as it currently exists: the OPPOSITE order, write first then
    # source. Same safe nesting (with) so cleanup semantics are comparable.
    def write_first_safe(task:, source:, write:, ledger:, hooks: {}, second_timeout: 0.25,
                         work_delay: 0.0)
      write.borrow(task: task) do |wrt|
        step(ledger, task, write, wrt, :write_prepare_first, "batch-1")
        wrt.prepare_write("batch-1")
        hooks[:after_first]&.open!
        hooks[:before_second]&.wait
        source.borrow(task: task, timeout: second_timeout) do |src|
          step(ledger, task, source, src, :source_read_then_write, "report-slice")
          src.query("report-slice")
          sleep(work_delay) if work_delay.positive?
        end
        wrt.write_row("report-row-#{task}")
        step(ledger, task, write, wrt, :write_committed, "batch-1")
      end
    end

    # The unsafe opposite-order integration: raw checkout with no ensure around
    # the first lease. A timeout/cancel on the second borrow leaves the first
    # object checked out forever (until operator recovery / process restart).
    def opposite_manual(task:, first_pool:, second_pool:, ledger:, hooks: {}, second_timeout: 0.25)
      first = first_pool.checkout_manual(task: task)
      step(ledger, task, first_pool, first, :first_manual_held, first.role)
      hooks[:after_first]&.open!
      hooks[:before_second]&.wait

      second = second_pool.checkout_manual(task: task, timeout: second_timeout)
      step(ledger, task, second_pool, second, :second_manual_held, second.role)
      second_pool.checkin_manual(task: task, connection: second, reason: "normal_block_exit")
      # Reaching here means both borrows succeeded. If checkout above raises,
      # this line is never reached and `first` stays checked out: the leaky
      # pattern the runbook forbids.
      first_pool.checkin_manual(task: task, connection: first, reason: "normal_block_exit")
    end

    # The verified convention: EVERY call class acquires pools in one global
    # order (canonical order here is source -> write). The former write-first
    # class is rewritten to the shared order; its write work happens only after
    # the source read inside the same nested critical section.
    def ordered_source_first(task:, source:, write:, ledger:, hooks: {}, second_timeout: 2.0,
                              work_delay: 0.05)
      source.borrow(task: task) do |src|
        step(ledger, task, source, src, :source_read, "report-slice")
        src.query("report-slice")
        hooks[:after_first]&.open!
        hooks[:before_second]&.wait
        write.borrow(task: task, timeout: second_timeout) do |wrt|
          step(ledger, task, write, wrt, :write_prepare, "batch-1")
          wrt.prepare_write("batch-1")
          sleep(work_delay) if work_delay.positive?
          wrt.write_row("report-row-#{task}")
          step(ledger, task, write, wrt, :write_committed, "batch-1")
        end
      end
    end

    # Cancellation-boundary workflow: holds the first lease inside the gem's
    # immediate-interrupt yield region and parks on a cancellable workflow gate.
    # A Thread#raise(JobCancelled) here is delivered promptly and the real
    # ConnectionPool#with ensure returns the first object.
    def cancel_at_boundary(task:, source:, ledger:, held_hook: nil, park_gate: nil)
      source.borrow(task: task) do |src|
        step(ledger, task, source, src, :first_lease_held_before_cancel_boundary)
        held_hook&.open!
        park_gate&.wait
        raise JobCancelled, "cancel token observed at workflow boundary" if park_gate&.open?
      end
    end
  end
end
