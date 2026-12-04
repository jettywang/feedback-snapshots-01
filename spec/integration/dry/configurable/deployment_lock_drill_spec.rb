# frozen_string_literal: true

# 部署检查的 RSpec 镜像：与 deploy_check/deployment_drill.rb 共用同一套演练逻辑。
# 复跑：
#   .feedback/bundle-env exec rspec -Ilib -Ispec --options /dev/null \
#     -r ./spec/spec_helper spec/integration/dry/configurable/deployment_lock_drill_spec.rb

require_relative "../../../../deploy_check/deployment_drill"

RSpec.describe "Deployment configuration-lock drill (FB-20261205-WORK-58444)" do
  let(:report) { DeploymentLockCheck::Drill.run }

  it "passes every lock-boundary and real-read checkpoint" do
    puts "\n#{report.text}"

    expect(report.failures).to be_empty, -> { "\n#{report.text}" }
    expect(report).to be_passed
  end

  it "covers the three closure distinctions and the two-reader drill" do
    status_by_id = report.checks.each_with_object({}) { |check, memo| memo[check.id] = check.passed? }

    # 声明已关闭：finalize! 让宿主/Config/嵌套 Config 进入 frozen 状态。
    expect(status_by_id["LOCK-01"]).to be(true)
    expect(status_by_id["LOCK-02"]).to be(true)

    # 直接赋值已关闭：writer / []= / configure / update 全部抛 FrozenConfigError。
    %w[LOCK-03 LOCK-04 LOCK-05 LOCK-06 LOCK-07].each do |check_id|
      expect(status_by_id[check_id]).to be(true), "#{check_id} should reject writes"
    end

    # 嵌套对象处理：嵌套 Config 递归冻结；作为值的统计对象默认不冻结；
    # freeze_values: true 的对照会真正冻结值对象。
    expect(status_by_id["LOCK-08"]).to be(true)
    expect(status_by_id["LOCK-09"]).to be(true)

    # 两个读取者 + 一次临时对象更新 + 统计值/固定安全配置的真实读值。
    %w[DRILL-01 DRILL-02 DRILL-03 DRILL-04 DRILL-05 DRILL-06].each do |check_id|
      expect(status_by_id[check_id]).to be(true), "#{check_id} should verify real reads"
    end

    # 使用相同默认的既有实例：共享统计对象引用、安全基线一致、同样受锁、能读到更新。
    %w[DEFAULT-01 DEFAULT-02 DEFAULT-03 DEFAULT-04].each do |check_id|
      expect(status_by_id[check_id]).to be(true), "#{check_id} should pin shared-default behavior"
    end
  end
end
