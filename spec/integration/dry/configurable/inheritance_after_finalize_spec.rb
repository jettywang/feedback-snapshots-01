# frozen_string_literal: true

RSpec.describe "Dry::Configurable deployment ordering" do
  # Regression for the deployment order where the parent service reads its
  # nested defaults and finalizes (seals) its class config first, and the
  # derived services are only born afterwards.
  #
  # The fixture keeps two observable construction counters:
  #   * config_builds counts nested Config objects allocated through a counted
  #     Config subclass (inheritance copies via #dup, which never runs #initialize);
  #   * lazy_factory_calls counts a constructor-backed lazy option that is only
  #     materialized on a value read.
  # Together with real reads/writes and object identity checks these catch both
  # isolation regressions: sharing mutable values after copying declarations, and
  # eagerly constructing per-service lazy options while copying the hierarchy.

  def build_parent_service(freeze_values:)
    counts = { config_builds: 0, lazy_factory_calls: 0 }

    counted_config = Class.new(Dry::Configurable::Config) do
      define_method(:initialize) do |settings, values: {}|
        counts[:config_builds] += 1
        super(settings, values: values)
      end
    end

    lazy_factory = lambda do |_default = nil|
      counts[:lazy_factory_calls] += 1
      { "mode" => "enforce", "generation" => counts[:lazy_factory_calls] }
    end

    exceptions_default = %w[docs.example.com status.example.com]
    paths_default = %w[/admin /internal]

    parent = Class.new do
      extend Dry.Configurable(config_class: counted_config)

      setting :service_name, default: "parent-gateway"

      setting :security_policy do
        setting :approved_exceptions, default: exceptions_default
        setting :protected_paths, default: paths_default
      end

      setting :runtime_toggles, default: nil, cloneable: true, constructor: lazy_factory
    end

    # The parent genuinely reads its nested defaults and the lazy option before
    # it is sealed, so these are the "already accessed" values under regression.
    parent_security = parent.config.security_policy
    parent_exceptions = parent_security.approved_exceptions
    parent_paths = parent_security.protected_paths
    parent_toggles = parent.config.runtime_toggles

    parent.finalize!(freeze_values: freeze_values)

    {
      counts: counts,
      parent: parent,
      counted_config: counted_config,
      parent_security: parent_security,
      parent_exceptions: parent_exceptions,
      parent_paths: parent_paths,
      parent_toggles: parent_toggles,
      exception_prototype: parent.settings[:security_policy].children[:approved_exceptions].default,
      paths_prototype: parent.settings[:security_policy].children[:protected_paths].default
    }
  end

  # Enacts the ordered deployment narrative and returns every observed object
  # and construction checkpoint for the facet examples below.
  def deploy_regression(freeze_values:)
    base = build_parent_service(freeze_values: freeze_values)
    counts = base[:counts]
    checkpoints = { after_parent: counts.dup }

    # Two child services and one grandchild, derived in that order after the seal.
    child_one = Class.new(base[:parent])
    child_two = Class.new(base[:parent])
    grandchild = Class.new(child_one)
    checkpoints[:after_derivation] = counts.dup

    # The first child adds its own setting through the public setting entry.
    child_one.setting(:child_deploy_overrides) do
      setting :extra_exceptions, default: %w[child-only.example]
    end
    checkpoints[:after_child_setting] = counts.dup

    # Its new nested member is constructed lazily on the first real read.
    child_overrides = child_one.config.child_deploy_overrides
    child_extra = child_overrides.extra_exceptions
    checkpoints[:after_child_new_read] = counts.dup

    # The other two layers are observed through their public config entries.
    child_one_security = child_one.config.security_policy
    child_two_security = child_two.config.security_policy
    grandchild_security = grandchild.config.security_policy

    child_one_exceptions = child_one_security.approved_exceptions
    child_two_exceptions = child_two_security.approved_exceptions
    grandchild_exceptions = grandchild_security.approved_exceptions

    child_one_paths = child_one_security.protected_paths
    child_two_paths = child_two_security.protected_paths
    grandchild_paths = grandchild_security.protected_paths

    child_one_toggles = child_one.config.runtime_toggles
    child_two_toggles = child_two.config.runtime_toggles
    grandchild_toggles = grandchild.config.runtime_toggles

    # The first child writes an approved exception into its inherited nested
    # list and mutates its own new nested member.
    approved_exception = "approved-by-child-one.example"
    child_one_exceptions << approved_exception
    child_extra << "mutated-child.example"

    base.merge(
      checkpoints: checkpoints,
      child_one: child_one,
      child_two: child_two,
      grandchild: grandchild,
      child_overrides: child_overrides,
      child_extra: child_extra,
      approved_exception: approved_exception,
      child_one_security: child_one_security,
      child_two_security: child_two_security,
      grandchild_security: grandchild_security,
      child_one_exceptions: child_one_exceptions,
      child_two_exceptions: child_two_exceptions,
      grandchild_exceptions: grandchild_exceptions,
      child_one_paths: child_one_paths,
      child_two_paths: child_two_paths,
      grandchild_paths: grandchild_paths,
      child_one_toggles: child_one_toggles,
      child_two_toggles: child_two_toggles,
      grandchild_toggles: grandchild_toggles
    )
  end

  shared_examples "a finalized-parent deployment with isolated derived services" do |freeze_values|
    let(:deployment) { deploy_regression(freeze_values: freeze_values) }

    it "freezes the parent config graph according to the freeze_values control" do
      expect(deployment[:parent].config).to be_frozen
      expect(deployment[:parent_security]).to be_frozen

      if freeze_values
        expect(deployment[:parent_exceptions]).to be_frozen
        expect(deployment[:parent_paths]).to be_frozen
        expect(deployment[:parent_toggles]).to be_frozen
      else
        expect(deployment[:parent_exceptions]).not_to be_frozen
        expect(deployment[:parent_paths]).not_to be_frozen
        expect(deployment[:parent_toggles]).not_to be_frozen
      end

      # Copies handed to the derived services are never the frozen parent objects.
      expect(deployment[:child_one_exceptions]).not_to be_frozen
      expect(deployment[:child_two_exceptions]).not_to be_frozen
      expect(deployment[:grandchild_exceptions]).not_to be_frozen
      expect(deployment[:child_one_toggles]).not_to be_frozen
      expect(deployment[:child_two_toggles]).not_to be_frozen
      expect(deployment[:grandchild_toggles]).not_to be_frozen
    end

    it "uses distinct config and mutable-value objects at every layer" do
      expect(deployment[:parent_security]).not_to equal(deployment[:child_one_security])
      expect(deployment[:parent_security]).not_to equal(deployment[:child_two_security])
      expect(deployment[:parent_security]).not_to equal(deployment[:grandchild_security])
      expect(deployment[:child_one_security]).not_to equal(deployment[:child_two_security])
      expect(deployment[:child_one_security]).not_to equal(deployment[:grandchild_security])
      expect(deployment[:child_two_security]).not_to equal(deployment[:grandchild_security])

      expect(deployment[:parent_exceptions]).not_to equal(deployment[:child_one_exceptions])
      expect(deployment[:parent_exceptions]).not_to equal(deployment[:child_two_exceptions])
      expect(deployment[:parent_exceptions]).not_to equal(deployment[:grandchild_exceptions])
      expect(deployment[:child_one_exceptions]).not_to equal(deployment[:child_two_exceptions])
      expect(deployment[:child_one_exceptions]).not_to equal(deployment[:grandchild_exceptions])
      expect(deployment[:child_two_exceptions]).not_to equal(deployment[:grandchild_exceptions])

      # Resolved mutable defaults are clones of the declaration prototype, not it.
      expect(deployment[:parent_exceptions]).not_to equal(deployment[:exception_prototype])
      expect(deployment[:child_one_exceptions]).not_to equal(deployment[:exception_prototype])
      expect(deployment[:child_two_exceptions]).not_to equal(deployment[:exception_prototype])
      expect(deployment[:grandchild_exceptions]).not_to equal(deployment[:exception_prototype])
      expect(deployment[:parent_paths]).not_to equal(deployment[:paths_prototype])

      expect(deployment[:parent_toggles]).not_to equal(deployment[:child_one_toggles])
      expect(deployment[:parent_toggles]).not_to equal(deployment[:child_two_toggles])
      expect(deployment[:parent_toggles]).not_to equal(deployment[:grandchild_toggles])

      # Each layer's config is wired to that layer's own copied settings and
      # keeps the counted config class through duplication.
      expect(deployment[:parent].config).to be_a(deployment[:counted_config])
      expect(deployment[:child_one].config).to be_a(deployment[:counted_config])
      expect(deployment[:child_two].config).to be_a(deployment[:counted_config])
      expect(deployment[:grandchild].config).to be_a(deployment[:counted_config])
      expect(deployment[:child_one].config._settings).to equal(deployment[:child_one].settings)
      expect(deployment[:child_two].config._settings).to equal(deployment[:child_two].settings)
      expect(deployment[:grandchild].config._settings).to equal(deployment[:grandchild].settings)

      deployed_exceptions = %w[docs.example.com status.example.com]
      expect(deployment[:parent_exceptions]).to eq(deployed_exceptions)
      expect(deployment[:child_two_exceptions]).to eq(deployed_exceptions)
      expect(deployment[:grandchild_exceptions]).to eq(deployed_exceptions)
      expect(deployment[:parent_paths]).to eq(%w[/admin /internal])
      expect(deployment[:child_two_paths]).to eq(%w[/admin /internal])
      expect(deployment[:grandchild_paths]).to eq(%w[/admin /internal])
    end

    it "limits the first child's new setting to the first child" do
      expect(deployment[:child_one].settings.key?(:child_deploy_overrides)).to be(true)
      expect(deployment[:parent].settings.key?(:child_deploy_overrides)).to be(false)
      expect(deployment[:child_two].settings.key?(:child_deploy_overrides)).to be(false)
      expect(deployment[:grandchild].settings.key?(:child_deploy_overrides)).to be(false)

      expect { deployment[:parent].config[:child_deploy_overrides] }
        .to raise_error(ArgumentError, /child_deploy_overrides/)
      expect { deployment[:child_two].config[:child_deploy_overrides] }
        .to raise_error(ArgumentError, /child_deploy_overrides/)
      expect { deployment[:grandchild].config[:child_deploy_overrides] }
        .to raise_error(ArgumentError, /child_deploy_overrides/)

      expect(deployment[:child_overrides]).to be_a(Dry::Configurable::Config)
      expect(deployment[:child_extra]).to eq(%w[child-only.example mutated-child.example])

      # The second child can still declare its own independent setting after the seal.
      deployment[:child_two].setting :sibling_marker, default: "second-child-service"
      expect(deployment[:child_two].config.sibling_marker).to eq("second-child-service")
      expect(deployment[:child_one].settings.key?(:sibling_marker)).to be(false)
      expect(deployment[:grandchild].settings.key?(:sibling_marker)).to be(false)
    end

    it "keeps the first child's writes and nested edits away from the other layers" do
      deployed_exceptions = %w[docs.example.com status.example.com]

      expect(deployment[:child_one_exceptions])
        .to eq(deployed_exceptions + [deployment[:approved_exception]])
      expect(deployment[:child_extra]).to eq(%w[child-only.example mutated-child.example])

      # An explicit assignment through the nested config entry is isolated too.
      deployment[:child_one].config.security_policy.protected_paths = %w[/admin /reports]
      expect(deployment[:child_one].config.security_policy.protected_paths)
        .to eq(%w[/admin /reports])

      expect(deployment[:parent_exceptions]).to eq(deployed_exceptions)
      expect(deployment[:parent].config.security_policy.approved_exceptions)
        .to eq(deployed_exceptions)
      expect(deployment[:child_two_exceptions]).to eq(deployed_exceptions)
      expect(deployment[:grandchild_exceptions]).to eq(deployed_exceptions)

      expect(deployment[:parent_paths]).to eq(%w[/admin /internal])
      expect(deployment[:child_two_paths]).to eq(%w[/admin /internal])
      expect(deployment[:grandchild_paths]).to eq(%w[/admin /internal])

      expected_toggles = { "mode" => "enforce", "generation" => 1 }
      expect(deployment[:parent_toggles]).to eq(expected_toggles)
      expect(deployment[:child_one_toggles]).to eq(expected_toggles)
      expect(deployment[:child_two_toggles]).to eq(expected_toggles)
      expect(deployment[:grandchild_toggles]).to eq(expected_toggles)
    end

    it "copies resolved values instead of reconstructing lazy options for descendants" do
      stage = { config_builds: 2, lazy_factory_calls: 1 }
      checkpoints = deployment[:checkpoints]

      expect(checkpoints[:after_parent]).to eq(stage)
      expect(checkpoints[:after_derivation]).to eq(stage)
      expect(checkpoints[:after_child_setting]).to eq(stage)
      expect(checkpoints[:after_child_new_read])
        .to eq(config_builds: 3, lazy_factory_calls: 1)
      expect(deployment[:counts]).to include(config_builds: 3, lazy_factory_calls: 1)
    end

    it "rejects writes against the sealed parent and keeps its values readable" do
      expect { deployment[:parent].config[:service_name] = "hijacked" }
        .to raise_error(Dry::Configurable::FrozenConfigError, /frozen config/i)
      expect { deployment[:parent].config.security_policy.approved_exceptions = %w[rogue.example] }
        .to raise_error(Dry::Configurable::FrozenConfigError)
      expect { deployment[:parent].configure { |config| config.service_name = "hijacked" } }
        .to raise_error(Dry::Configurable::FrozenConfigError)

      expect(deployment[:parent].config.service_name).to eq("parent-gateway")
      expect(deployment[:parent].config.security_policy.approved_exceptions)
        .to eq(%w[docs.example.com status.example.com])

      if freeze_values
        expect { deployment[:parent_exceptions] << "rogue.example" }.to raise_error(FrozenError)
        expect(deployment[:parent_exceptions]).to eq(%w[docs.example.com status.example.com])
      end
    end
  end

  context "when the parent finalizes without freezing values (normal configurable subclasses)" do
    include_examples "a finalized-parent deployment with isolated derived services", false
  end

  context "when the parent finalizes with freeze_values: true (frozen-value control)" do
    include_examples "a finalized-parent deployment with isolated derived services", true
  end

  it "propagates a first child's later setting to a grandchild born afterwards, lazily per class" do
    base = build_parent_service(freeze_values: false)
    counts = base[:counts]
    parent = base[:parent]

    first_child = Class.new(parent)
    second_child = Class.new(parent)

    first_child.setting :later_nested do
      setting :items, default: %w[late-a.example]
    end

    # Declaring the setting builds declarations only, not Config objects.
    expect(counts[:config_builds]).to eq(2)

    grandchild = Class.new(first_child)

    # Derivation copies the resolved parent graph via #dup; the new nested option
    # declared on first_child is still unread and therefore not constructed.
    expect(counts[:config_builds]).to eq(2)

    expect(grandchild.settings.key?(:later_nested)).to be(true)
    expect(grandchild.config.later_nested.items).to eq(%w[late-a.example])
    expect(counts[:config_builds]).to eq(3)

    expect(first_child.config.later_nested.items).to eq(%w[late-a.example])
    expect(counts[:config_builds]).to eq(4)

    expect(grandchild.config.later_nested).not_to equal(first_child.config.later_nested)
    expect(grandchild.config.later_nested.items)
      .not_to equal(first_child.config.later_nested.items)

    grandchild.config.later_nested.items << "grandchild-approved.example"

    expect(first_child.config.later_nested.items).to eq(%w[late-a.example])
    expect(second_child.settings.key?(:later_nested)).to be(false)
    expect(second_child.config.security_policy.approved_exceptions)
      .to eq(%w[docs.example.com status.example.com])
    expect(parent.config.security_policy.approved_exceptions)
      .to eq(%w[docs.example.com status.example.com])
  end

  it "keeps derived services independent of an in-place mutation of the parent's own list" do
    base = build_parent_service(freeze_values: false)
    parent = base[:parent]

    child_one = Class.new(parent)
    child_two = Class.new(parent)
    grandchild = Class.new(child_one)

    deployed_exceptions = %w[docs.example.com status.example.com]

    # The parent's already-read mutable object is changed directly, as a probe.
    base[:parent_exceptions] << "parent-late-mutation.example"

    expect(base[:parent_exceptions]).to eq(deployed_exceptions + ["parent-late-mutation.example"])
    expect(child_one.config.security_policy.approved_exceptions).to eq(deployed_exceptions)
    expect(child_two.config.security_policy.approved_exceptions).to eq(deployed_exceptions)
    expect(grandchild.config.security_policy.approved_exceptions).to eq(deployed_exceptions)

    child_one.config.security_policy.approved_exceptions << "child-one.example"

    expect(child_two.config.security_policy.approved_exceptions).to eq(deployed_exceptions)
    expect(grandchild.config.security_policy.approved_exceptions).to eq(deployed_exceptions)
    expect(parent.config.security_policy.approved_exceptions)
      .to eq(deployed_exceptions + ["parent-late-mutation.example"])
  end

  it "keeps the sequence intact when a child's commit is rejected before the second child is born" do
    base = build_parent_service(freeze_values: false)
    parent = base[:parent]
    counts = base[:counts]

    deployed_exceptions = %w[docs.example.com status.example.com]
    child_one = Class.new(parent)
    child_one.config.security_policy.approved_exceptions << "approved-before-rejected-commit.example"

    # The attempted commit against the sealed parent is rejected at the public entry.
    expect { parent.config.security_policy.approved_exceptions = %w[rogue.example] }
      .to raise_error(Dry::Configurable::FrozenConfigError)

    # The rejected write changed neither the deployed parent list nor the child's approval.
    expect(parent.config.security_policy.approved_exceptions).to eq(deployed_exceptions)
    expect(child_one.config.security_policy.approved_exceptions)
      .to eq(deployed_exceptions + ["approved-before-rejected-commit.example"])

    # The second child is derived only after the failed commit; copying stays lazy.
    child_two = Class.new(parent)
    expect(counts[:config_builds]).to eq(2)
    expect(child_two.config.security_policy.approved_exceptions).to eq(deployed_exceptions)
    expect(child_two.config.security_policy.approved_exceptions)
      .not_to include("approved-before-rejected-commit.example")
    expect(parent.config.security_policy.approved_exceptions).to eq(deployed_exceptions)
  end
end
