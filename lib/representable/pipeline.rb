module Representable
  # Allows to implement a pipeline of filters where a value gets passed in and the result gets
  # passed to the next callable object.
  class Pipeline < Array
    Stop = Class.new

    # options is mutable.
    def call(input, options)
      inject(input) do |memo, block|
        res = evaluate(block, memo, options)
        return(Stop) if Stop == res

        res
      end
    end

  private
    def evaluate(block, input, options)
      block.call(input, options)
    end


    # Runs the already-compiled pipeline and records each step's actual memo.
    # Options and getters are not re-evaluated here.
    module Provenance
      def self.call(binding, pipeline, options, dossier, initial = nil)
        field = ::Representable::Provenance::Renderer.build_field(binding, options)
        trace = ::Representable::Provenance::Trace.new(binding, options)
        trace.value = initial

        pipeline.each do |function|
          name = ::Representable::Provenance.function_name(function)
          trace.before_call(function)

          dossier.getter_calls += 1 if name == "GetValue" || name == "Getter"

          result =
            if name == "Serialize" || name == "Collect" || name == "Collect::Hash"
              dossier.with_parent(field, nil) { function.call(trace.value, options) }
            else
              function.call(trace.value, options)
            end

          trace.add(function, trace.value, result, options)
          if Pipeline::Stop == result
            trace.stop!(function)
            return finish(field, trace, dossier, result)
          end

          trace.value = result
        end

        finish(field, trace, dossier, trace.value)
      end

      # The collection and lonely-hash representers apply one fragment
      # pipeline to the whole document. They are recorded as a single entry.
      def self.call_collect(binding, pipeline, options, dossier, input)
        field = ::Representable::Provenance::Renderer.build_field(binding, options)
        trace = ::Representable::Provenance::Trace.new(binding, options)

        result = dossier.with_parent(field, nil) { pipeline.call(input, options) }

        trace.add(::Representable::Collect, input, result)
        trace.add(::Representable::WriteFragment, result, result)
        field.steps = trace.steps
        field.written = result
        field.source = :collection
        dossier.record(field)
        result
      end

      def self.finish(field, trace, dossier, result)
        ::Representable::Provenance::Renderer.finalize_field(field, trace)
        dossier.record(field)
        result
      end
    end

    module Macros # TODO: explicit test.
      # Macro to quickly modify an array of functions via Pipeline::Insert and return a
      # Pipeline instance.
      def insert(functions, new_function, options)
        Pipeline.new(Pipeline::Insert.(functions, new_function, options))
      end
    end
    extend Macros
  end # Pipeline


  # Collect applies a pipeline to each element of input.
  class Collect < Pipeline
    # when stop, the element is skipped. (should that be Skip then?)
    def call(input, options)
      dossier = ::Representable::Provenance.dossier_from(options)
      arr = []
      input.each_with_index do |item_fragment, i|
        result =
          if dossier
            dossier.with_index(i) { super(item_fragment, options.merge(index: i)) }
          else
            super(item_fragment, options.merge(index: i))
          end
        Pipeline::Stop == result ? next : arr << result
      end
      arr
    end

    class Hash < Pipeline
      def call(input, options)
        dossier = ::Representable::Provenance.dossier_from(options)

        {}.tap do |hsh|
          input.each { |key, item_fragment|
            hsh[key] =
              if dossier
                dossier.with_index(key) { super(item_fragment, options) }
              else
                super(item_fragment, options)
              end
          }# DISCUSS: NO :fragment set.
        end
      end
    end
  end
end
