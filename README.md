# ApkSigner
A simple web-based tool for signing Android APKs. Upload your APK, select the signature schemes, and download the signed file. Built with Node.js, it requires no Java.

## Features
- Supports v1 (JAR), v2, v3, and v3.1 signatures
- Custom RSA keys and certificates (PEM)
- Built-in signing credentials
- Automatic APK alignment
- Signature verification
- SHA-256 checksum generation
- Automatic file cleanup
- Simple web interface and REST API
- Resumable downloads

## Installations
``` bash
git clone https://github.com/fahimahamed1/ApkSigner.git
cd ApkSigner
npm install
npm start
```

Open the app in your browser:
``` text
http://localhost:3000
```

### How It Works
Each APK goes through these steps:

1. Validate the upload and remove old signatures.
2. Align ZIP entries (4-byte, 4096-byte for `.so` files).
3. Add v1 JAR signatures if enabled.
4. Build v2, v3, and v3.1 signing blocks.
5. Insert the signing block into the APK.
6. Verify the signed APK and compute its SHA-256 checksum.
7. Save the result and return the download info.

## License
See the [LICENSE](LICENSE) file for details.
