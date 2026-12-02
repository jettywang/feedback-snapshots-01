# Representable

Representable maps Ruby objects to documents and back.
![Build
Status](https://github.com/trailblazer/representable/actions/workflows/ci.yml/badge.svg?branch=master)
[![Gem Version](https://badge.fury.io/rb/representable.svg)](http://badge.fury.io/rb/representable)


In other words: Take an object and decorate it with a representer module. This will allow you to render a JSON, XML or YAML document from that object. But that's only half of it! You can also use representers to parse a document and create or populate an object.

Representable is helpful for all kind of mappings, rendering and parsing workflows. However, it is mostly useful in API code. Are you planning to write a real REST API with representable? Then check out the [Roar](https://github.com/trailblazer/roar) gem first, save work and time and make the world a better place instead.


## Full Documentation

Representable comes with a rich set of options and semantics for parsing and rendering documents. Its [full documentation](https://trailblazer.to/2.1/docs/representable.html) can be found on the Trailblazer site.

## Example

What if we're writing an API for music - songs, albums, bands.

```ruby
class Song < OpenStruct
end

song = Song.new(title: "Fallout", track: 1)
```

## Defining Representations

Representations are defined using representer classes, called _decorator, or modules.

In these examples, let's use decorators

```ruby
class SongRepresenter < Representable::Decorator
  include Representable::JSON

  property :title
  property :track
end
```

In the representer the #property method allows declaring represented attributes of the object. All the representer requires for rendering are readers on the represented object, e.g. `#title` and `#track`. When parsing, it will call setters - in our example, that'd be `#title=` and `#track=`.


## Rendering

Mixing in the representer into the object adds a rendering method.

```ruby
SongRepresenter.new(song).to_json
#=> {"title":"Fallout","track":1}
```

## Parsing

It also adds support for parsing.

```ruby
song = SongRepresenter.new(song).from_json(%{ {"title":"Roxanne"} })
#=> #<Song title="Roxanne", track=nil>
```

Note that parsing hashes per default does [require string keys](https://trailblazer.to/2.1/docs/representable.html#representable-api-symbol-keys) and does _not_ pick up symbol keys.


## Collections

Let's add a list of composers to the song representation.

```ruby
class SongRepresenter < Representable::Decorator
  include Representable::JSON

  property :title
  property :track
  collection :composers
end
```

Surprisingly, `#collection` lets us define lists of objects to represent.

```ruby
Song.new(title: "Fallout", composers: ["Stewart Copeland", "Sting"]).
  extend(SongRepresenter).to_json

#=> {"title":"Fallout","composers":["Stewart Copeland","Sting"]}
```

And again, this works both ways - in addition to the title it extracts the composers from the document, too.


## Nesting

Representers can also manage compositions. Why not use an album that contains a list of songs?

```ruby
class Album < OpenStruct
end

album = Album.new(name: "The Police", songs: [song, Song.new(title: "Synchronicity")])
```

Here comes the representer that defines the composition.

```ruby
class AlbumRepresenter < Representable::Decorator
  include Representable::JSON

  property :name
  collection :songs, decorator: SongRepresenter, class: Song
end
```

## Inline Representers

If you don't want to maintain two separate modules when nesting representations you can define the `SongRepresenter` inline.

```ruby
class AlbumRepresenter < Representable::Decorator
  include Representable::JSON

  property :name

  collection :songs, class: Song do
    property :title
    property :track
    collection :composers
  end
end
```

## Public XML Output Convention

For cooperation interfaces that publish namespaced XML, `Representable::XML::PublicOutput` adds an optional, opt-in public rendering on top of `Representable::XML::Namespace`. The approval table identifies every releasable field by the triple **namespace URI + node position (`:element`/`:attribute`) + field definition**. Prefixes are only output spelling: two partners may map the same URI to different prefixes (or to the default namespace) without changing the approvals, and an element and an attribute with the same local name never share an approval.

```ruby
class PartnerDocument < Representable::Decorator
  feature Representable::XML
  feature Representable::XML::Namespace
  feature Representable::XML::PublicOutput

  namespace "urn:partner:common"
  namespace_def partner: "urn:partner:common"
  namespace_def ledger: "urn:partner:ledger"

  public_output do
    allow field: :published_code, uri: "urn:partner:common", position: :element
    allow field: :ledger_ref,     uri: "urn:partner:ledger", position: :attribute
  end

  property :published_code, as: "code", namespace: "urn:partner:common"
  property :internal_code,  as: "code", namespace: "urn:partner:ledger"
  property :ledger_ref,     as: "ref",  attribute: true, namespace: "urn:partner:ledger"
end

document = PartnerDocument.new(object)
document.to_xml          # internal/raw XML: every declared field, unchanged
document.to_public_xml   # public XML: only the approved coordinates
document.to_xml(public: true)                         # same as #to_public_xml
document.to_xml(public: Representable::XML::PublicOutput::Policy.new([...])) # ad-hoc table
```

The convention only affects XML rendering when the public option is enabled. Plain `#to_xml` output (including prefix switching) and plain JSON/Hash output from the same model fields are unaffected, and parsing is unchanged. `test/xml_public_output_test.rb` verifies the behavior with an independent Nokogiri reader that resolves nodes by namespace URI, local name and attribute position across two prefix/default-namespace profiles.


## More

Representable has many more features and can literally parse and render any kind of document to an arbitrary Ruby object graph.

Please check the [official documentation for more](https://trailblazer.to/2.1/docs/representable.html#representable-api).


## Installation

The representable gem runs with all Ruby versions >= 2.4.0.
t
```ruby
gem 'representable'
```

### Dependencies

Representable does a great job with JSON, it also features support for XML, YAML and pure ruby
hashes. But Representable did not bundle dependencies for JSON and XML.

If you want to use JSON, add the following to your Gemfile:

```ruby
gem 'multi_json'
```

If you want to use XML, add the following to your Gemfile:

```ruby
gem 'nokogiri'
```

## Copyright

Representable started as a heavily simplified fork of the ROXML gem. Big thanks to Ben Woosley for his extremely inspiring work.

* Copyright (c) 2011-2020 Nick Sutterer <apotonick@gmail.com>
* ROXML is Copyright (c) 2004-2009 Ben Woosley, Zak Mandhro and Anders Engstrom.

Representable is released under the [MIT License](https://www.opensource.org/licenses/MIT).
