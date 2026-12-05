const admin = require('firebase-admin');

const ALLOWED_TOPICS = new Set([
  'all_users',
  'hod',
  'lecturers',
  'students',
  'level_100',
  'level_200',
  'level_300',
  'level_400',
]);

function getMessaging() {
  if (!admin.apps.length) {
    if (!process.env.FIREBASE_SERVICE_ACCOUNT_JSON) {
      throw new Error('FIREBASE_SERVICE_ACCOUNT_JSON environment variable is not set');
    }
    const serviceAccount = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT_JSON);
    admin.initializeApp({
      credential: admin.credential.cert(serviceAccount),
    });
  }
  return admin.messaging();
}

async function sendTargetedNotice({ title, body, targetAudience, noticeId, category }) {
  const topic = ALLOWED_TOPICS.has(targetAudience) ? targetAudience : 'all_users';
  const cleanBody = (body || '').toString().trim();

  const message = {
    topic,
    notification: {
      title: `${category ? `[${category}] ` : ''}${title}`,
      body: cleanBody.length > 140 ? `${cleanBody.slice(0, 137)}...` : cleanBody,
    },
    data: {
      notice_id: String(noticeId ?? ''),
      target_audience: topic,
      click_action: 'FLUTTER_NOTIFICATION_CLICK',
    },
    android: {
      priority: 'high',
      notification: {
        channelId: 'eleesa_notices_high',
        sound: 'default',
      },
    },
    apns: {
      payload: {
        aps: {
          sound: 'default',
          badge: 1,
        },
      },
    },
  };

  return getMessaging().send(message);
}

module.exports = { sendTargetedNotice, ALLOWED_TOPICS };