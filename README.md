# SSL Certificate Checker

公開ドメインの HTTPS サーバ証明書を取得する日本語 Web ツールです。

## 機能
- CN、Subject、Issuer、SAN、有効期限、残日数
- SHA-256 フィンガープリント、シリアル番号、公開鍵ビット数
- ホスト名一致、Node.js の証明書検証結果、TLS バージョン、暗号スイート
- 接続先 IPv4、取得できた証明書チェーン

## Vercel で公開する
1. https://vercel.com/new を開き、GitHub アカウントを接続する。
2. このリポジトリを Import。
3. Framework Preset は Other、Root Directory はリポジトリ直下、Build Command / Output Directory は既定のままにする。
4. Deploy。発行された URL で www.google.com を入力して動作を確認する。

外部パッケージ、データベース、環境変数は不要です。

## ローカル実行
Node.js 22 と npm を用意し、`npm run dev` で Vercel CLI を起動します。

## 制限と安全性
- 公開 IPv4、443 ポート、TLS 1.2 以上のみ。地域や IP により結果が異なる場合があります。
- DNS で解決した IP を検証して直接接続し、SNI を指定します。プライベート・予約 IP、IP リテラル、任意ポートは拒否します。
- 期限切れ等でも情報取得を試みるため、当該 TLS ソケットの証明書検証失敗を許容します。取得結果には検証状態を表示します。
- DNS/TLS タイムアウトと簡易的なインスタンス単位のレート制限を設定しています。一般公開時はプラットフォーム側のレート制限・ネットワーク制限・利用量監視も検討してください。
- ルート証明書はチェーンに含まれないことがあります。失効確認（OCSP/CRL）は未実装です。
- デプロイ先での実通信テストは未実施です。
