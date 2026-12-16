// SQS intake · one item per queue message. The message body is the EventBridge event.
const r = $input.first().json || {};
return (r.Messages || []).map(m => ({ json: { message_id: m.MessageId, receipt_handle: m.ReceiptHandle, body: m.Body } }));
