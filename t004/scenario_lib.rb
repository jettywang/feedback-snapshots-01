# frozen_string_literal: true

require_relative "boot"

module T004
  module ScenarioLib
    GATE_TRIGGER_SQL = <<~SQL
      CREATE OR REPLACE FUNCTION t004_reject_gated_member() RETURNS trigger AS $$
      DECLARE g t004_failure_gate%ROWTYPE;
      BEGIN
        SELECT * INTO g FROM t004_failure_gate WHERE id = 1;
        IF g.armed AND g.batch_ref = NEW.business_batch_ref AND g.member_no = NEW.member_no THEN
          RAISE EXCEPTION 'T004 injected constraint failure on %#%: %',
            NEW.business_batch_ref, NEW.member_no, COALESCE(g.failure_message, 'unique constraint violation')
            USING ERRCODE = '23505';
        END IF;
        RETURN NEW;
      END;
      $$ LANGUAGE plpgsql;
      DROP TRIGGER IF EXISTS trg_t004_reject_gate ON t004_members;
      CREATE TRIGGER trg_t004_reject_gate BEFORE INSERT ON t004_members
        FOR EACH ROW EXECUTE FUNCTION t004_reject_gated_member();
    SQL

    def install_gate_trigger!
      ActiveRecord::Base.connection.execute(GATE_TRIGGER_SQL)
    end

    def arm_gate!(batch_ref, member_no, message = "target constraint rejected member")
      conn = ActiveRecord::Base.connection
      conn.execute(
        "UPDATE t004_failure_gate SET armed=true, batch_ref=#{conn.quote(batch_ref)},
         member_no=#{member_no.to_i}, failure_message=#{conn.quote(message)} WHERE id=1"
      )
    end

    def disarm_gate!
      ActiveRecord::Base.connection.execute(
        "UPDATE t004_failure_gate SET armed=false, batch_ref=NULL, member_no=NULL, failure_message=NULL WHERE id=1"
      )
    end

    def gate_armed?
      ActiveRecord::Base.connection.select_value("SELECT armed FROM t004_failure_gate WHERE id=1") == "t"
    end

    # Build the deterministic member job whose Active Job id is the business credential.
    def member_job(batch_ref, member_no, member_key)
      job = T004::MemberJob.new(batch_ref, member_no, member_key)
      job.job_id = member_key
      job
    end

    # Customer admission: ledger row + Solid Queue member enqueue atomically.
    # The server-side gate may reject the insert with a constraint error.
    def admit_member!(sq_batch, batch_ref, member_no, member_key, ledger: true)
      conn = ActiveRecord::Base.connection
      ActiveRecord::Base.transaction do
        if ledger
          conn.execute(
            "INSERT INTO t004_members (business_batch_ref, member_no, member_key, active_job_id, state, updated_at)
             VALUES (#{conn.quote(batch_ref)}, #{member_no.to_i}, #{conn.quote(member_key)},
                     #{conn.quote(member_key)}, 'admitted', now())"
          )
        end
        sq_batch.enqueue { member_job(batch_ref, member_no, member_key).enqueue }
        conn.execute(
          "UPDATE t004_members SET state='enqueued', updated_at=now()
           WHERE business_batch_ref=#{conn.quote(batch_ref)} AND member_no=#{member_no.to_i}"
        ) if ledger
      end
      true
    rescue ActiveRecord::StatementInvalid, PG::Error => error
      { rejected: true, error_class: error.class.name, message: error.message.to_s.lines.first.to_s.strip[0, 240] }
    end

    def ensure_receipt!(batch_ref, expected)
      conn = ActiveRecord::Base.connection
      conn.execute(
        "INSERT INTO t004_batches (business_batch_ref, expected_members, receipt_status, receipt_member_count, updated_at)
         VALUES (#{conn.quote(batch_ref)}, #{expected.to_i}, 'open', 0, now())
         ON CONFLICT (business_batch_ref) DO UPDATE SET expected_members=EXCLUDED.expected_members, updated_at=now()"
      )
    end

    def update_receipt!(batch_ref, status, count)
      conn = ActiveRecord::Base.connection
      conn.execute(
        "UPDATE t004_batches SET receipt_status=#{conn.quote(status)}, receipt_member_count=#{count.to_i}, updated_at=now()
         WHERE business_batch_ref=#{conn.quote(batch_ref)}"
      )
    end

    def register_worker_process!(name = "t004-worker")
      SolidQueue::Process.register(kind: "Worker", pid: Process.pid, name: "#{name}-#{Process.pid}-#{rand(1e6)}")
    end

    # Drain all ready executions by claiming and performing them in this process.
    def drain_ready!(process, queues: %w[t004 t004_normal default background], max_rounds: 200, settle: 0.02)
      performed = 0
      max_rounds.times do
        claimed = []
        queues.each do |q|
          begin
            claimed.concat(SolidQueue::ReadyExecution.claim(q, 256, process.id))
          rescue StandardError
            begin
              claimed.concat(SolidQueue::ReadyExecution.claim("*", 256, process.id))
            rescue StandardError
            end
          end
        end
        break if claimed.empty?
        claimed.each { |execution| execution.perform; performed += 1 }
        sleep settle
      end
      performed
    end

    def naive_ordinal_summary(batch_ref, expected_numbers)
      # The incident's buggy reconciliation: match member *numbers* globally,
      # with no scope on the business batch credential.
      conn = ActiveRecord::Base.connection
      expected_numbers.map do |no|
        row = conn.select_one(
          "SELECT business_batch_ref, member_no, member_key FROM t004_members
           WHERE member_no = #{no.to_i} ORDER BY id ASC LIMIT 1"
        )
        { expected_no: no, matched_batch: row && row["business_batch_ref"], matched_key: row && row["member_key"] }
      end
    end

    def scoped_member_keys(batch_ref)
      ActiveRecord::Base.connection.select_values(
        "SELECT member_key FROM t004_members WHERE business_batch_ref=#{ActiveRecord::Base.connection.quote(batch_ref)} ORDER BY member_no, id"
      )
    end

    def sq_batch_for_business_ref(batch_ref)
      SolidQueue::Batch.where("metadata LIKE ?", "%#{batch_ref}%").order(:id).last
    end

    def json_line(payload)
      puts "T004_JSON " + JSON.generate(payload)
    end
  end
end

require "json"
