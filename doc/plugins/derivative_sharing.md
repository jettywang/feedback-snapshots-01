---
title: Derivative Sharing
---

The [`derivative_sharing`][derivative_sharing] plugin generates time-limited
share links for [derivatives], confirming that the link targets the derivative
spec the sharing service actually approved. It depends on the `derivatives`
plugin, and regular attachment URLs keep working as before.

```rb
plugin :derivative_sharing, signer: -> (file, expires_in:) {
  # hand the actual object and the approved time limit to your signing
  # service (e.g. a cloud storage signed URL), and return the URL
}
```

The signer is only ever called with the actual stored object and the approved
time limit. If no signer is configured, the regular URL of the object is
returned.

## Approving a spec

When the sharing service approves one derivative spec with a time limit,
record the approval on the attacher. The grant snapshots the object that was
approved at that moment:

```rb
attacher.approve_derivative_share(:small, expires_in: 300)
```

Approving a spec whose derivative hasn't been generated yet raises a
`Shrine::Error`, because a grant must reference an actual object.

## Generating links

`Attacher#derivative_share_url` returns a result object whose status lets
callers distinguish a signed derivative, a placeholder, and an expired
authorization:

```rb
link = attacher.derivative_share_url(:small)

link.signed?      # derivative exists and approval is valid
link.placeholder? # derivative missing or not approved for the current object
link.expired?     # approved time limit has elapsed
link.url          # signed URL, or the default URL for placeholders
```

Missing or unapproved specs fall back to the [`default_url`][default_url]
placeholder, so the UI can keep rendering a placeholder image. Expired
authorizations return no URL and are never re-signed.

## Records and re-application

Recorded grants are exposed via `Attacher#derivative_shares` and persisted in
the attachment data, each stating which object was actually signed and the
time limit it was approved with:

```rb
attacher.derivative_shares #=> [#<ShareGrant name=:small file_id="abc..." expires_in=300>]
```

When a derivative version is replaced, the old grant no longer matches the
current object, so link generation falls back to the placeholder until the
share is re-applied. The old grant keeps following its original expiry
decision:

```rb
attacher.add_derivative(:small, new_file)           # version replaced
attacher.derivative_share_url(:small).placeholder?  #=> true

attacher.approve_derivative_share(:small, expires_in: 600)
attacher.derivative_share_url(:small).signed?       #=> true

attacher.derivative_shares.map(&:expires_in)        #=> [300, 600]
```

[derivative_sharing]: https://github.com/shrinerb/shrine/blob/master/lib/shrine/plugins/derivative_sharing.rb
[derivatives]: https://shrinerb.com/docs/plugins/derivatives
[default_url]: https://shrinerb.com/docs/plugins/default_url
