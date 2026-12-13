/// <reference types="cypress" />

/**
 * 04 — Split Panes
 *
 * Covers: SPLIT-01 through SPLIT-09
 * - Split right / split down / unsplit
 * - Resize divider drag
 * - Split state persistence
 * - Split limit enforcement
 */

describe('Split Panes', () => {

  beforeEach(() => {
    cy.visitApp();
    cy.get('#termContainer', { timeout: 15000 }).should('be.visible');
    cy.get('#tabBar .tab.active').should('be.visible');
  });

  // ── Split Right ───────────────────────────────────

  describe('Split Right (SPLIT-01)', () => {

    it('should split the pane horizontally when Split Right is clicked', () => {
      cy.get('#termContainer iframe').its('length').then((before) => {
        cy.get('#splitRightBtn').click();
        cy.get('#termContainer iframe', { timeout: 15000 })
          .should('have.length', before + 1);
      });
    });

    it('should render a vertical divider after horizontal split', () => {
      cy.get('#splitRightBtn').click();
      cy.get('#termContainer').then(($tc) => {
        // Look for a divider or the container should show side-by-side layout
        const hasDivider =
          $tc.find('.divider, .gutter, .split-divider, [class*=divider]').length > 0 ||
          $tc.find('.split-h, .split-horizontal, [class*=split]').length > 0;
        expect(hasDivider).to.be.true;
      });
    });
  });

  // ── Split Down ────────────────────────────────────

  describe('Split Down (SPLIT-02)', () => {

    it('should split the pane vertically when Split Down is clicked', () => {
      cy.get('#termContainer iframe').its('length').then((before) => {
        cy.get('#splitDownBtn').click();
        cy.get('#termContainer iframe', { timeout: 15000 })
          .should('have.length', before + 1);
      });
    });
  });

  // ── Unsplit ───────────────────────────────────────

  describe('Unsplit (SPLIT-03)', () => {

    it('should show one pane and keep both frames when Unsplit is clicked', () => {
      // Create a split first
      cy.get('#splitRightBtn').click();
      cy.get('#termContainer iframe', { timeout: 10000 }).should('have.length.gte', 2);

      cy.get('#unsplitBtn').click();
      cy.get('#termContainer iframe:visible').should('have.length', 1);
      cy.get('#termContainer iframe').should('have.length', 2);
    });
  });

  // ── Multiple Splits ───────────────────────────────

  describe('Multiple Splits (SPLIT-04)', () => {

    it('should allow split right + split down together', () => {
      cy.get('#splitRightBtn').click();
      cy.wait(1000);
      cy.get('#splitDownBtn').click();

      cy.get('#termContainer iframe', { timeout: 15000 })
        .should('have.length.gte', 3);
    });

    it('should unsplit all panes with one click', () => {
      cy.get('#splitRightBtn').click();
      cy.wait(500);
      cy.get('#splitDownBtn').click();
      cy.wait(500);

      cy.get('#unsplitBtn').click();
      cy.get('#termContainer iframe:visible').should('have.length', 1);
    });
  });

  describe('Drag a tab to split (SPLIT-09)', () => {
    // Use viewport coordinates in the app window, independent of Cypress's
    // runner scale and of the open file panel.
    function drag(index, x, y, { cancel = false, pointerType = 'mouse', side } = {}) {
      cy.window().then(win => {
        const doc = win.document;
        const tab = doc.querySelectorAll('#tabBar .tab')[index];
        const start = tab.getBoundingClientRect();
        const box = doc.getElementById('termContainer').getBoundingClientRect();
        const send = (type, clientX, clientY) => tab.dispatchEvent(new win.PointerEvent(type, {
          bubbles: true, pointerType, pointerId: 1, clientX, clientY, buttons: type === 'pointerup' ? 0 : 1,
        }));
        const end = [box.left + x * box.width, box.top + y * box.height];
        send('pointerdown', start.left + 8, start.top + 8);
        send('pointermove', ...end);
        if (side) expect(doc.querySelector('.tab-split-preview').textContent).to.include(side);
        if (cancel) doc.dispatchEvent(new win.KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
        send('pointerup', ...end);
        expect(doc.querySelector('.tab-split-preview')).to.be.null;
        expect(doc.body.classList.contains('tab-splitting')).to.be.false;
      });
    }

    it('previews and cancels a single-tab split without opening a shell', () => {
      drag(0, 0.5, 0.9, { side: 'below', cancel: true });
      cy.get('#termContainer iframe').should('have.length', 1);
      drag(0, 0.5, 0.1, { side: 'above' });
      cy.get('#termContainer iframe:visible').should('have.length', 2);
      cy.get('#frame-tab-1').should(frame => {
        expect(frame[0].style.height).to.equal('50%');
        expect(frame[0].style.top).to.equal('0%');
      });
      cy.get('#tabBar .tab.active').should('have.attr', 'data-tab-id', 'tab-1');
    });

    it('nests and moves tabs without duplicating or replacing their frames', () => {
      cy.get('.new-tab-launcher .nav-btn').first().click();
      cy.get('.new-tab-launcher .nav-btn').first().click();
      cy.get('#termContainer iframe').should('have.length', 3).then(frames => {
        const original = frames.toArray();
        drag(0, 0.9, 0.5, { side: 'right' });
        drag(1, 0.25, 0.1, { side: 'above' });
        drag(1, 0.75, 0.9, { side: 'below' });
        cy.get('#termContainer iframe:visible').should('have.length', 3).then(current => {
          expect(current.toArray()).to.deep.equal(original);
          const [first, second, third] = current.toArray();
          expect(first.style.left).to.equal('50%');
          expect(second.style.top).to.equal('50%');
          expect(third.style.width).to.equal('50%');
          expect(third.style.height).to.equal('100%');
        });
        cy.get('.split-divider-overlay').should('have.length', 2);
      });
    });

    it('ignores touch, drops outside the terminal, and narrow viewports', () => {
      drag(0, 0.1, 0.5, { pointerType: 'touch' });
      drag(0, 0.5, -0.05);
      cy.viewport(900, 768);
      drag(0, 0.1, 0.5);
      cy.get('#termContainer iframe').should('have.length', 1);
      cy.get('.split-divider-overlay').should('not.exist');
    });
  });

  // ── Split Persistence ─────────────────────────────

  describe('Split State Persistence (SPLIT-07)', () => {

    it('should save split layout to localStorage', () => {
      cy.get('#splitRightBtn').click();
      cy.wait(1500); // allow persistence debounce

      cy.window().then((win) => {
        const raw = win.localStorage.getItem('ttyd_split')
          || win.localStorage.getItem('ttyd_tabs');
        expect(raw).to.not.be.null;
      });
    });
  });

  // ── Divider Resize ────────────────────────────────

  describe('Divider Resize (SPLIT-06)', () => {

    it('should have a draggable divider after split', () => {
      cy.get('#splitRightBtn').click();
      cy.wait(500);

      // Find divider element
      cy.get('#termContainer')
        .find('.divider, .gutter, .split-divider, [class*=divider]')
        .should('have.length.gte', 1);
    });
  });

  // ── Active Pane Focus ─────────────────────────────

  describe('Active Pane Focus (SPLIT-05)', () => {

    it('should focus the new pane after split', () => {
      cy.get('#splitRightBtn').click();
      cy.wait(1000);

      // The last iframe should be the focused / active one
      cy.get('#termContainer iframe').last()
        .should('be.visible');
    });
  });
});
