class Zenlog < Formula
  desc "Turns a huge log into a 30-line digest with the first failure on top"
  homepage "https://github.com/PedroACFerreira/ZenLog"
  version "0.1.1"
  license any_of: ["MIT", "Unlicense"]

  # Official v0.1.1 release SHA-256 digests from SHA256SUMS.
  on_macos do
    on_arm do
      url "https://github.com/PedroACFerreira/ZenLog/releases/download/v#{version}/zenlog-#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "f68b62b2e0e239afed737d45e01951d3d030f40f6db683e38fe2fc8738a1a85d"
    end
    on_intel do
      url "https://github.com/PedroACFerreira/ZenLog/releases/download/v#{version}/zenlog-#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "29ee4cc14088fdd11956ae8854833903dc2c3273520ee92929a6458687d77d97"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/PedroACFerreira/ZenLog/releases/download/v#{version}/zenlog-#{version}-aarch64-unknown-linux-musl.tar.gz"
      sha256 "54014d6d24516147facb7f2309d0ee2a3ae048e6db8a035e57905dd6cf50151c"
    end
    on_intel do
      url "https://github.com/PedroACFerreira/ZenLog/releases/download/v#{version}/zenlog-#{version}-x86_64-unknown-linux-musl.tar.gz"
      sha256 "9dc3d77b2faa9902f8892ac3a79ca7ac7b3a1a62691ae711241a91a926df115f"
    end
  end

  head do
    url "https://github.com/PedroACFerreira/ZenLog.git", branch: "main"
    depends_on "rust" => :build
  end

  def install
    if build.head?
      system "cargo", "install", *std_cargo_args
    else
      zlog_bin = (buildpath/"zlog").exist? ? buildpath/"zlog" : Dir[buildpath/"*/zlog"].first
      odie "zlog binary not found in archive" unless zlog_bin
      bin.install zlog_bin
    end
  end

  test do
    (testpath/"app.log").write <<~EOS
      2026-01-01T00:00:00Z INFO server started
      2026-01-01T00:00:01Z ERROR database connection refused
    EOS
    ENV["ZLOG_CACHE_DIR"] = (testpath/"cache").to_s
    assert_match "database connection refused", shell_output("#{bin}/zlog --llm app.log")
    assert_match version.to_s, shell_output("#{bin}/zlog --version")
  end
end
