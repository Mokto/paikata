import { Component } from '@angular/core';
import { DomSanitizer, SafeHtml } from '@angular/platform-browser';

@Component({ selector: 'app-preview', template: '<div [innerHTML]="preview"></div>' })
export class PreviewComponent {
  preview: SafeHtml;
  constructor(private sanitizer: DomSanitizer) {}

  show(markdown: string) {
    // ruleid: angular-trust-bypass
    this.preview = this.sanitizer.bypassSecurityTrustHtml(render(markdown));
    // ok: angular-trust-bypass
    this.preview = this.sanitizer.bypassSecurityTrustHtml('<b>fixed</b>');
    // ok: angular-trust-bypass
    this.preview = this.sanitizer.sanitize(1, render(markdown));
  }
}
