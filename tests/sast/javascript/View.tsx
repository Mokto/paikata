import DOMPurify from 'dompurify';

export function Comment({ body, html }: { body: string; html: string }) {
  return (
    <div>
      {/* ruleid: react-dangerous-html */}
      <div dangerouslySetInnerHTML={{ __html: body }} />
      {/* ok: react-dangerous-html */}
      <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />
      {/* ok: react-dangerous-html */}
      <div dangerouslySetInnerHTML={{ __html: '<br/>' }} />
      {/* ok: react-dangerous-html */}
      <div>{body}</div>
    </div>
  );
}

export const legacy = (markup: string) =>
  // ruleid: react-dangerous-html
  React.createElement('div', { dangerouslySetInnerHTML: { __html: markup } });
