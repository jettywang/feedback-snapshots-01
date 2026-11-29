# frozen_string_literal: true

require "dry-validation"

module PurchaseRequisition
  # Shared dry-validation contract structure for both actions of a purchase
  # requisition: drafting (拟定) and review (复核). Callers subclass it to
  # inherit the common field validation and may add their own rules on top.
  class RequisitionContract < Dry::Validation::Contract
    # Fields whose change affects who is allowed to approve; touching any of
    # them invalidates the review receipts that cover them.
    PERMISSION_FIELDS = %i[amount currency budget_code department].freeze

    # Fields a drafter may adjust without forcing a re-review.
    FORM_FIELDS = %i[title note].freeze

    ALL_FIELDS = (FORM_FIELDS + PERMISSION_FIELDS).freeze

    params do
      required(:title).filled(:string, max_size?: 80)
      required(:amount).filled(:integer, gt?: 0)
      required(:currency).filled(:string, included_in?: %w[CNY USD EUR])
      required(:department).filled(:string, max_size?: 40)
      required(:budget_code).filled(:string, format?: /\ABG-\d{4}\z/)
      optional(:note).maybe(:string, max_size?: 500)
    end
  end

  # The drafting action inherits the common field validation as-is.
  class DraftContract < RequisitionContract
    params do
      # no extra fields: the schema chains to the shared parent structure
    end
  end

  # The review action re-checks the saved attributes against the same
  # contract structure before a receipt is issued.
  class ReviewContract < RequisitionContract
    params do
      # no extra fields: the schema chains to the shared parent structure
    end
  end
end
