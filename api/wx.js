import crypto from "node:crypto";

function sign(...parts) {
  return crypto.createHash("sha1").update(parts.sort().join("")).digest("hex");
}

function decrypt(encrypted, aesKeyB64, corpId) {
  const key = Buffer.from(aesKeyB64 + "=", "base64");
  const iv = key.subarray(0, 16);
  const decipher = crypto.createDecipheriv("aes-256-cbc", key, iv);
  decipher.setAutoPadding(false);
  let buf = Buffer.concat([decipher.update(encrypted, "base64"), decipher.final()]);
  const pad = buf[buf.length - 1];
  buf = buf.subarray(0, buf.length - pad);
  const msgLen = buf.readUInt32BE(16);
  const msg = buf.subarray(20, 20 + msgLen).toString("utf8");
  const from = buf.subarray(20 + msgLen).toString("utf8");
  if (from !== corpId) throw new Error("corpId mismatch");
  return msg;
}

export default function handler(req, res) {
  try {
    const { msg_signature, timestamp, nonce, echostr } = req.query;

    // GET: 企业微信 URL 验证
    if (req.method === "GET") {
      if (sign(process.env.WX_TOKEN, timestamp, nonce, echostr) !== msg_signature) {
        return res.status(403).send("bad signature");
      }
      return res.send(decrypt(echostr, process.env.WX_AES_KEY, process.env.CORP_ID));
    }

    // POST: 接收消息
    if (req.method === "POST") {
      const body = typeof req.body === "string" ? req.body : JSON.stringify(req.body);
      const encrypt = (body.match(/<Encrypt><!\[CDATA\[(.*?)\]\]><\/Encrypt>/) || [])[1];
      if (!encrypt || sign(process.env.WX_TOKEN, timestamp, nonce, encrypt) !== msg_signature) {
        return res.status(403).send("bad signature");
      }
      const xml = decrypt(encrypt, process.env.WX_AES_KEY, process.env.CORP_ID);
      const content = (xml.match(/<Content><!\[CDATA\[(.*?)\]\]><\/Content>/) || [])[1];
      console.log("收到消息:", content);
      return res.send("success");
    }

    return res.status(405).send("method not allowed");
  } catch (e) {
    return res.status(500).send("error: " + e.message);
  }
}
