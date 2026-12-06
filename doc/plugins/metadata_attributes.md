---
title: Metadata Attributes
---

The [`metadata_attributes`][metadata_attributes] plugin allows you to write
attachment metadata to additional record attributes. You can configure the
plugin with a hash of mappings:

```rb
plugin :metadata_attributes, :size => :size, :mime_type => :type
# or
plugin :metadata_attributes
Attacher.metadata_attributes :size => :size, :mime_type => :type
```

The above configuration will write `size` metadata field to `<attachment>_size`
record attribute, and `mime_type` metadata field to `<attachment>_type` record
attribute.

```rb
user.avatar = image
user.avatar.metadata["size"]      #=> 95724
user.avatar_size                  #=> 95724
user.avatar.metadata["mime_type"] #=> "image/jpeg"
user.avatar_type                  #=> "image/jpeg"

user.avatar = nil
user.avatar_size #=> nil
user.avatar_type #=> nil
```

## Model and Entity

With the [`model`][model] plugin, any method that internally calls
`Attacher#write` will trigger metadata attributes writing (`Attacher#assign`,
`Attacher#attach`, `Attacher#change`, `Attacher#set`).

```rb
attacher.file.metadata["mime_type"] = "other/type"
attacher.write
attacher.record.avatar_type #=> "other/type"
```

If you're using the [`entity`][entity] plugin, metadata attributes will be
added to `Attacher#column_values`:

```rb
attacher.assign(io)
attacher.column_values #=>
# {
#   :image_data => '{ ... }',
#   :image_size => 95724,
#   :image_type => "image/jpeg",
# }
```

Any metadata attributes that were declared but are missing on the record will
be skipped.

## Full attribute name

If you want to specify the full record attribute name, pass the record
attribute name as a string instead of a symbol.

```rb
Attacher.metadata_attributes :filename => "original_filename"
```
```rb
photo.image = image
photo.original_filename #=> "nature.jpg"
```

## Explicit source and provenance

The shorthand above derives the metadata source from the mapping key, so the
source is only implied. When a public record attribute needs to name its real
source explicitly, pass a hash with `:source` and `:provenance`:

```rb
Attacher.metadata_attributes(
  display_name: { source: :filename, provenance: :user }
)
```

The value is still read from the metadata field given by `:source` (here
`"filename"`), but the mapping now also records *where that value came from*
(here `:user`, meaning the name the user supplied). The provenance is stored
inside the attachment data, so it survives serialization and round trips:

```rb
attacher.attach(image)
attacher.attribute_provenance(:image_display_name) #=> :user
attacher.attribute_source_known?(:image_display_name) #=> true
```

A full record column name can be combined with an explicit source by making
the mapping key a string, or via the optional `:column` option:

```rb
Attacher.metadata_attributes(
  "original_filename" => { source: :filename, provenance: :user }
)
```

Re-declaring an attribute with a *different* source or provenance raises
`Shrine::Error` rather than letting the last merge silently win. Re-registering
the exact same declaration is idempotent. Declarations that resolve to the
same record column are also rejected when column values are generated.

### Attachments without provenance

Attachments persisted before provenance tracking existed remain fully
readable. Because their source genuinely cannot be confirmed, the provenance
is reported as `:unknown` instead of being guessed:

```rb
attacher.attribute_provenance(:image_display_name) #=> :unknown
attacher.attribute_source_known?(:image_display_name) #=> false
```

### Internal changes keep the authorized external name

The provenance is written once per source and is never overwritten. A later
assignment that changes the internal metadata column (for example
`metadata["filename"]`) updates the value that gets synced, but cannot replace
the already authorized provenance of the external attribute:

```rb
attacher.attach(image)                       # provenance: :user
attacher.file.metadata["filename"] = "x.jpg"
attacher.set(attacher.file)
attacher.attribute_provenance(:image_display_name) #=> :user (unchanged)
```

[metadata_attributes]: https://github.com/shrinerb/shrine/blob/master/lib/shrine/plugins/metadata_attributes.rb
[entity]: https://shrinerb.com/docs/plugins/entity
[model]: https://shrinerb.com/docs/plugins/model
