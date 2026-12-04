const fs = require('fs');
const FILE_PATH = '/tmp/waps';

const START_MARKERS = ['Guest-group', 'SSO_Guest_Users'];
const END_MARKERS = ['always', 'default-darrp-optimize'];

try {
    const stats = fs.statSync(FILE_PATH);
    console.log('file size:', stats.size, 'bytes');

    const buf = fs.readFileSync(FILE_PATH);
    const rawStr = buf.toString('latin1');

    // 1. 起点：取最靠后的起始标记，并跳过标记文本本身
    let startIdx = -1;
    for (const m of START_MARKERS) {
        const p = rawStr.indexOf(m);
        if (p !== -1) startIdx = Math.max(startIdx, p + m.length);
    }
    if (startIdx === -1) {
        console.log("[-] can not find Guest-group or SSO_Guest_Users");
        process.exit(0);
    }

    // 2. 终点：取最近的结束标记
    let endIdx = rawStr.length;
    for (const m of END_MARKERS) {
        const p = rawStr.indexOf(m, startIdx);
        if (p !== -1) endIdx = Math.min(endIdx, p);
    }

    // 3. 截出数据区
    const coreData = rawStr.substring(startIdx, endIdx);

    // 4. 按二进制 0 切分，逐个检查
    //    唯一丢弃规则：包含不可打印字符的字段
    const fields = coreData.split('\x00');
	
    const tokens = [];
    for (const f of fields) {
		let isUsername = false;
        
        // 将字符串转回 Buffer 来查十六进制特征，或者直接查转义字符串
        if (f.includes('\x02AD\\')) {
            isUsername = true;
        }
        if (/[^\x20-\x7E]|[.,&*()]/.test(f)&& !isUsername) 
			continue;   // 含不可打印字符 → 丢弃
        const t = f.trim();
		
        if (t.length === 0) 
			continue;           // 空串丢弃（0x00 连续出现产生的）
		
		if (isUsername) {
            // 提取去掉不可见字符后的真实用户名（如果 \x02ADE 是前缀，也许你需要截取）
            // 这里假设直接保留整个字符串，或者去掉前面的 \x02
            let cleanUser = t.replace(/^[\x00-\x1F\x7F]+/, ''); // 去掉不可见字符
            tokens.push(cleanUser); 
        } else  {
            // 这是紧随其后的密码
            tokens.push(t);
        }

		//console.log(`[debug] f: ${f}`);
    }

    //console.log(`[debug] tokens: ${tokens.length}`);
    //tokens.forEach((t, i) => console.log(`  [${i}] "${t}"`));

    // 5. 两两配对
    const accounts = [];
    for (let i = 0; i + 1 < tokens.length; i += 2) {
        accounts.push({ user: tokens[i], pass: tokens[i + 1] });
    }

    // 6. 去重
    const seen = new Set();
    const unique = accounts.filter(a => {
        const key = a.user + '|' + a.pass;
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
    });

    console.log(`\n[+] complete, found ${unique.length}:\n`);
    unique.forEach((acc, idx) => {
        console.log(`[${idx + 1}] username: ${acc.user} | password: ${acc.pass}`);
    });

} catch (err) {
    console.error(`[!] read error: ${err.message}`);
}