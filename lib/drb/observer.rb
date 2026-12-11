# frozen_string_literal: false
require 'observer'

module DRb
  # The Observable module extended to DRb.  See Observable for details.
  module DRbObservable
    include Observable

    # Notifies observers of a change in state.  See also
    # Observable#notify_observers
    #
    # The set of observers is snapshotted before dispatch.  That keeps a
    # long-running callback from blocking a concurrent (re)subscription and
    # ensures that observers which unsubscribed, or which are pruned because
    # their callback failed, can neither be reached by the in-flight
    # notification nor mutate the collection while it is being iterated.
    def notify_observers(*arg)
      if defined? @observer_state and @observer_state
        if defined? @observer_peers
          # Work from a stable copy: add_observer/delete_observer (including
          # the failure-driven pruning below) mutate @observer_peers, not this
          # snapshot, so iteration can never skip or revive a recipient.
          @observer_peers.dup.each do |observer, method|
            begin
              observer.__send__(method, *arg)
            rescue
              delete_observer(observer)
            end
          end
        end
        @observer_state = false
      end
    end
  end
end
