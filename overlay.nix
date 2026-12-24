final: prev:

{
  # https://github.com/tytso/e2fsprogs/issues/152
  e2fsprogs-nofortify = prev.e2fsprogs.overrideAttrs (super: {
    pname = "e2fsprogs-nofortify";
    hardeningDisable = (super.hardeningDisable or [ ]) ++ [ "fortify3" ];
    nativeCheckInputs = (super.nativeCheckInputs or [ ]) ++ [ final.which ];
  });

  sevenzip =
    let
      inherit (final) _7zz;
      _7z-link = final.runCommand "_7z-link" { } ''
        mkdir -p $out/bin
        ln -sfn ${_7zz}/bin/7zz "$out/bin/7z"
      '';
    in
    final.symlinkJoin {
      name = "sevenzip";
      paths = [
        _7zz
        _7z-link
      ];
    };

  erofs-utils = prev.erofs-utils.overrideAttrs (_: rec {
    version = "1.8.10";
    src = final.fetchFromGitHub {
      owner = "erofs";
      repo = "erofs-utils";
      rev = "v${version}";
      sha256 = "1qlig9q1fdjl0zn7206dbv7w5ssjg4az4hg7y3vk69ly0zbmwkil";
    };
  });

  # jefferson stops at the first file name that is not valid UTF-8, and the rest
  # of the file system is missing. Drop the patch once this is fixed there.
  jefferson = prev.jefferson.overridePythonAttrs (super: {
    patches = (super.patches or [ ]) ++ [
      ./jefferson-non-utf8-names.patch
      # It also keeps one name for each inode, so hard links are missing, deleted
      # files are back, and a file replaced by a rename has its old content.
      ./jefferson-names.patch
    ];
    doCheck = true;
    nativeCheckInputs = (super.nativeCheckInputs or [ ]) ++ [
      final.python3Packages.pytestCheckHook
      final.python3Packages.pytest-cov-stub
    ];
  });

  pythonPackagesExtensions = prev.pythonPackagesExtensions ++ [
    (python-final: python-prev: {
      # Earlier versions fail on archives that have a 64-bit symbol table.
      arpy =
        if final.lib.versionAtLeast python-prev.arpy.version "2.4.0" then
          python-prev.arpy
        else
          python-prev.arpy.overridePythonAttrs {
            version = "2.4.0";
            src = final.fetchFromGitHub {
              owner = "onekey-sec";
              repo = "arpy";
              tag = "2.4.0";
              hash = "sha256-SOJuk2JY952g6O3Tn2YA4Z3mYOnusERXmsHbfzD44kE=";
            };
            nativeCheckInputs = [ python-final.pytest ];
          };
    })
  ];

  unblob = final.callPackage ./package.nix { };
}
