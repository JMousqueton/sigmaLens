# Corporate CA for development behind Zscaler

`zscaler-root-ca.pem` is the public Zscaler Root CA, exported from the macOS System keychain
(`security find-certificate -a -c "Zscaler Root CA" -p /Library/Keychains/System.keychain`). It is a public certificate, not a secret.

Set `SL_ZSCALER=1` in `.env` and outbound HTTPS from the app (the SigmaHQ ruleset download and its release lookup) trusts
this root **in addition to** the current certifi trust store, and clears Python's strict X.509 flag because this root's
basicConstraints is not marked critical. Verification of the chain and host name stays on. Production, where there is no
Zscaler, leaves `SL_ZSCALER=0`. `SL_ZSCALER_CA` points at a different root file.

Sites Zscaler does not inspect (GitHub's API presents its own certificate) keep verifying against the normal store, which
is why the root is added to it rather than replacing it. An older design shipped a frozen bundle, and a bundle made before
GitHub moved to a newer Sectigo root made the scheduled update fail with `unable to get local issuer certificate`.

For another inspecting proxy, or for other tools, build a bundle by hand:

    cat "$(.venv/bin/python -c 'import certifi;print(certifi.where())')" certs/zscaler-root-ca.pem > /tmp/ca-bundle.pem
    export SSL_CERT_FILE=/tmp/ca-bundle.pem
    export SL_RELAX_X509_STRICT=1     # only for roots whose basicConstraints is not marked critical

Known limit: Zscaler policy may still block `codeload.github.com` (HTTP 403). Download the SigmaHQ archive
another way and import it offline: `python -m sigmalens.cli rulesets-fetch --ref <commit> --file sigma.tar.gz`.
