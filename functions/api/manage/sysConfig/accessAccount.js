import { getDatabase } from '../../../utils/databaseAdapter.js';
import { getSecurityConfig } from './security.js';
import { hashPassword, verifyPassword } from '../../../utils/auth/passwordHash.js';
import { destroySessionsByAuthType } from '../../../utils/auth/sessionManager.js';

// 访问账号设置（管理面板登录账号/密码）
// 本接口位于 /api/manage/ 下，由 manage 中间件做管理员鉴权：
// 管理员已配置时必须有 admin 会话，未配置时按现有规则放行以便首次设置。
// 账号密码存入 KV/D1 的 manage@sysConfig@security（密码只存哈希），
// 环境变量 BASIC_USER / BASIC_PASS 仅作初始/兜底，面板保存的值优先。

function json(body, status = 200) {
    return new Response(JSON.stringify(body), {
        status,
        headers: { 'content-type': 'application/json' },
    });
}

export async function onRequest(context) {
    const { request, env } = context;
    const db = getDatabase(env);
    const settings = await getSecurityConfig(db, env);
    const admin = settings.auth.admin || {};
    const hasPassword = !!(admin.adminPassword && String(admin.adminPassword).trim());

    if (request.method === 'GET') {
        // 只回账号与是否已设密码，绝不回显密码/哈希
        return json({
            username: admin.adminUsername || '',
            hasPassword,
            configured: hasPassword || !!(admin.adminUsername && String(admin.adminUsername).trim()),
        });
    }

    if (request.method === 'POST') {
        let body;
        try {
            body = await request.json();
        } catch {
            return json({ error: '请求格式不正确' }, 400);
        }
        const currentPassword = body.currentPassword || '';
        const newUsername = String(body.newUsername || '').trim();
        const newPassword = body.newPassword || '';
        const confirmPassword = body.confirmPassword || '';

        if (!newUsername) {
            return json({ error: '登录账号不能为空' }, 400);
        }
        if (!hasPassword && !newPassword) {
            return json({ error: '请设置新密码' }, 400);
        }
        if (newPassword && newPassword !== confirmPassword) {
            return json({ error: '两次输入的新密码不一致' }, 400);
        }
        // 已有密码时必须验当前密码，防止会话被借用时直接改密
        if (hasPassword) {
            const ok = await verifyPassword(currentPassword, admin.adminPassword);
            if (!ok) {
                return json({ error: '当前密码不正确' }, 401);
            }
        }

        settings.auth.admin = {
            adminUsername: newUsername,
            adminPassword: newPassword ? await hashPassword(newPassword) : admin.adminPassword,
        };
        delete settings.auth.user?._hasPassword;
        delete settings.auth.admin?._hasPassword;

        await db.put('manage@sysConfig@security', JSON.stringify(settings));
        // 账号/密码变更后清除所有管理员会话，下次登录用新账号密码
        await destroySessionsByAuthType(env, 'admin');

        return json({ message: 'access account saved', username: newUsername, hasPassword: true });
    }

    return json({ error: 'Method not allowed' }, 405);
}
