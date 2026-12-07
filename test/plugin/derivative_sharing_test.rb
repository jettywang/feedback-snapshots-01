require "test_helper"
require "shrine/plugins/derivative_sharing"
require "shrine/storage/file_system"
require "tmpdir"
require "fileutils"

describe Shrine::Plugins::DerivativeSharing do
  before do
    @signer_calls = []
    signer = -> (file, expires_in:) do
      @signer_calls << { id: file.id, expires_in: expires_in }
      "https://share.example.test/#{file.id}?expires_in=#{expires_in}"
    end

    @root = Dir.mktmpdir

    @shrine = Class.new(Shrine)
    @shrine.storages[:cache] = Shrine::Storage::FileSystem.new(File.join(@root, "cache"))
    @shrine.storages[:store] = Shrine::Storage::FileSystem.new(File.join(@root, "store"))
    @shrine.plugin :derivative_sharing, signer: signer
    @shrine::Attacher.default_url { |derivative:, **| "/placeholders/#{derivative}.jpg" }

    @attacher = @shrine::Attacher.new
    @attacher.attach(fakeio("original"))
  end

  after do
    FileUtils.remove_entry(@root)
  end

  describe "existing derivative spec" do
    it "signs the actually approved object with the approved time limit" do
      small = @attacher.add_derivative(:small, fakeio("small"))
      @attacher.approve_derivative_share(:small, expires_in: 300)

      link = @attacher.derivative_share_url(:small)

      assert link.signed?
      refute link.placeholder?
      refute link.expired?
      assert_equal "https://share.example.test/#{small.id}?expires_in=300", link.url
      assert_equal small.id, link.file_id
      assert_equal [{ id: small.id, expires_in: 300 }], @signer_calls
    end

    it "records which object was actually signed" do
      small = @attacher.add_derivative(:small, fakeio("small"))
      @attacher.approve_derivative_share(:small, expires_in: 300)

      grants = @attacher.derivative_shares

      assert_equal 1, grants.count
      assert_equal :small,   grants[0].name
      assert_equal small.id, grants[0].file_id
      assert_equal 300,      grants[0].expires_in
    end

    it "keeps normal attachment URLs working" do
      small = @attacher.add_derivative(:small, fakeio("small"))
      @attacher.approve_derivative_share(:small, expires_in: 300)

      assert_equal @attacher.file.url, @attacher.url
      assert_equal small.url,          @attacher.url(:small)
    end

    it "persists share grants in attachment data" do
      small = @attacher.add_derivative(:small, fakeio("small"))
      @attacher.approve_derivative_share(:small, expires_in: 300)

      reloaded = @shrine::Attacher.new
      reloaded.load_data(@attacher.data)

      link = reloaded.derivative_share_url(:small)

      assert link.signed?
      assert_equal [small.id], reloaded.derivative_shares.map(&:file_id)
    end
  end

  describe "derivative spec not generated yet" do
    it "returns a placeholder link without signing anything" do
      link = @attacher.derivative_share_url(:large)

      assert link.placeholder?
      assert_equal "/placeholders/large.jpg", link.url
      assert_empty @signer_calls
    end

    it "returns a placeholder link for a derivative without approval" do
      @attacher.add_derivative(:small, fakeio("small"))

      link = @attacher.derivative_share_url(:small)

      assert link.placeholder?
      assert_equal "/placeholders/small.jpg", link.url
      assert_empty @signer_calls
    end

    it "refuses to approve a derivative that does not exist" do
      error = assert_raises(Shrine::Error) do
        @attacher.approve_derivative_share(:large, expires_in: 300)
      end

      assert_match "cannot approve sharing for missing derivative :large", error.message
      assert_empty @attacher.derivative_shares
    end
  end

  describe "expired authorization" do
    it "reports the link as expired and does not sign again" do
      @attacher.add_derivative(:small, fakeio("small"))
      @attacher.approve_derivative_share(:small, expires_in: 300)

      future = Time.now + 301
      Time.stubs(:now).returns(future)
      link = @attacher.derivative_share_url(:small)
      Time.unstub(:now)

      assert link.expired?
      refute link.signed?
      assert_nil link.url
      assert_empty @signer_calls
    end
  end

  describe "re-applying after version replacement" do
    it "requires a new approval for the replaced object" do
      @attacher.add_derivative(:small, fakeio("small v1"))
      @attacher.approve_derivative_share(:small, expires_in: 300)
      assert @attacher.derivative_share_url(:small).signed?

      @attacher.add_derivative(:small, fakeio("small v2"))
      link = @attacher.derivative_share_url(:small)

      assert link.placeholder?
      assert_equal 1, @signer_calls.count
    end

    it "signs the replacement on re-application while the old grant keeps its expiry" do
      original = @attacher.add_derivative(:small, fakeio("small v1"))
      @attacher.approve_derivative_share(:small, expires_in: 300)

      replacement = @attacher.add_derivative(:small, fakeio("small v2"))
      @attacher.approve_derivative_share(:small, expires_in: 600)

      link = @attacher.derivative_share_url(:small)

      assert link.signed?
      assert_equal "https://share.example.test/#{replacement.id}?expires_in=600", link.url

      grants = @attacher.derivative_shares
      assert_equal [original.id, replacement.id], grants.map(&:file_id)
      assert_equal [300, 600],                  grants.map(&:expires_in)
    end

    it "keeps the old grant following its original expiry decision" do
      @attacher.add_derivative(:small, fakeio("small v1"))
      old_grant = @attacher.approve_derivative_share(:small, expires_in: 300)
      old_expires_at = old_grant.expires_at

      @attacher.add_derivative(:small, fakeio("small v2"))
      @attacher.approve_derivative_share(:small, expires_in: 600)

      assert_equal old_expires_at, @attacher.derivative_shares[0].expires_at
      assert_equal 300,            @attacher.derivative_shares[0].expires_in
    end
  end

  describe "attachment change" do
    it "clears share grants" do
      @attacher.add_derivative(:small, fakeio("small"))
      @attacher.approve_derivative_share(:small, expires_in: 300)

      @attacher.attach(fakeio("other"))

      assert_empty @attacher.derivative_shares
    end
  end
end
