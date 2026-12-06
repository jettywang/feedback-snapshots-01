# frozen_string_literal: true

# 工单注销领域模型。
#
# 关联语义（与 schema.sql 对应）：
#   Ticket#attachments   one_to_many 独占附件，批准后 :delete（before_destroy，单条 SQL 清理）
#   Ticket#tags          many_to_many 共用标签，批准后 :nullify（before_destroy，只删关系键行）
#   Ticket#intake_email  one_to_one  独占来件，批准后 :destroy（before_destroy 内加载并销毁，
#                                     来件自身的前置/后置钩子仍会完整执行）
#
# 依赖动作不是静态写死的：每次注销按当次批准结果，在专用的一次性子类上挂载
# association_dependencies 插件配置，保证“依据当次批准选择”。
#
# 钩子统一放在独立模块里、插件加载之后再 include，确保位于插件 InstanceMethods
# 之上，super 链顺序为：业务钩子 -> 插件依赖动作 -> 模型基类空钩子。
module TicketCancellation
  class PostHookFailure < StandardError; end

  # 记录模型钩子与插件依赖动作的真实触发顺序
  class HookRecorder
    attr_reader :events

    def initialize
      @events = []
    end

    def record(event)
      @events << event
    end

    def to_a
      @events.dup
    end
  end

  # 票据自身钩子
  module TicketHooks
    def before_destroy
      TicketCancellation.recorder&.record("Ticket#before_destroy(id=#{id})")
      super
    end

    def after_destroy
      super
      TicketCancellation.recorder&.record("Ticket#after_destroy(id=#{id})")
    end
  end

  # 独占来件钩子；after_destroy 末尾按开关注入失败
  module IntakeEmailHooks
    def before_destroy
      TicketCancellation.recorder&.record("IntakeEmail#before_destroy(id=#{id})")
      super
    end

    def after_destroy
      super
      TicketCancellation.recorder&.record("IntakeEmail#after_destroy(id=#{id})")
      if self.class.fail_after_destroy?
        raise TicketCancellation::PostHookFailure,
              "injected failure in after_destroy of intake email"
      end
    end
  end

  module Domain
    def self.build(db)
      attachments = Class.new(Sequel::Model(db[:attachments]))
      attachments.send(:set_columns, [:id, :ticket_id, :filename])

      tags = Class.new(Sequel::Model(db[:tags]))
      tags.send(:set_columns, [:id, :name])

      join = Class.new(Sequel::Model(db[:ticket_tags]))
      join.send(:set_columns, [:ticket_id, :tag_id])

      intake_emails = Class.new(Sequel::Model(db[:intake_emails])) do
        # 后段回调失败注入开关：仅第一次注销尝试打开，重试前由服务层关闭
        def self.fail_next_after_destroy!
          @fail_after_destroy = true
        end

        def self.disable_failure!
          @fail_after_destroy = false
        end

        def self.fail_after_destroy?
          @fail_after_destroy == true
        end
      end
      intake_emails.send(:set_columns, [:id, :ticket_id, :message_id])
      intake_emails.plugin :association_dependencies
      intake_emails.include(IntakeEmailHooks)

      receipts = Class.new(Sequel::Model(db[:cancellation_receipts]))
      receipts.send(:set_columns, [:id, :ticket_id, :idempotency_key, :approved_actions,
                       :hook_order, :sql_stream, :state, :note, :created_at])

      tickets = Class.new(Sequel::Model(db[:tickets])) do
        one_to_many :attachments, class: attachments, key: :ticket_id
        many_to_many :tags, class: tags, join_table: :ticket_tags,
                             left_key: :ticket_id, right_key: :tag_id
        one_to_one :intake_email, class: intake_emails, key: :ticket_id
      end
      tickets.send(:set_columns, [:id, :subject, :status])
      tickets.plugin :association_dependencies
      tickets.include(TicketHooks)

      Struct.new(:Ticket, :Attachment, :Tag, :TicketTag, :IntakeEmail, :Receipt)
             .new(tickets, attachments, tags, join, intake_emails, receipts)
    end
  end

  class << self
    attr_accessor :recorder
  end
end
