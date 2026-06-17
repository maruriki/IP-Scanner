# IP Scanner

ローカルネットワーク内のデバイスを検出する GUI ツールです。  
Raspberry Pi フィルタリング、ホスト名解決、差分スキャンなどの機能を備えています。

## 機能

- **IP レンジスキャン** — 指定した IP 範囲に ping を送り、応答したデバイスを一覧表示
- **Raspberry Pi フィルタリング** — MAC アドレスのベンダープレフィックスで Raspberry Pi のみを絞り込み
- **ホスト名解決** — ping -a / mDNS PTR クエリ / DNS 逆引き / NetBIOS の順に解決
- **差分スキャン** — 前回スキャンとの増減を色分けして表示（追加: 緑 / 削除: 赤）
- **列ソート** — IP アドレス・MAC アドレス・ホスト名でソート可能
- **セルコピー** — 行をダブルクリックしてセルの値をクリップボードにコピー
- **スキャン停止** — スキャン中にいつでも中断可能

## 動作環境

- Python 3.10 以上
- Windows（arp / ping -a / nbtstat を使用）
- 依存ライブラリ: Python 標準ライブラリのみ（追加インストール不要）

## 使い方

```bash
python main.py
```

## ファイル構成

```
IP Scanner/
├── main.py        # エントリーポイント
├── app.py         # GUI アプリ (tkinter)
├── network.py     # ネットワーク処理（ping / MAC / ホスト名解決）
├── constants.py   # 定数（MACベンダー / カラーテーマ）
├── README.md
└── LICENSE
```

## ライセンス

MIT License — 詳細は [LICENSE](LICENSE) を参照してください。

## 作者

maruriki & claude
