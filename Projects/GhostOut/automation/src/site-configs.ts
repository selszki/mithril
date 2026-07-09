import type { SiteConfig } from './types'

export const SiteConfigs: SiteConfig[] = [
  // ========== INTELIUS ==========
  {
    domain: 'intelius.com',
    name: 'Intelius',
    optout_url: 'https://www.intelius.com/opt-out',
    form_steps: [
      {
        name: 'search_existing',
        url: 'https://www.intelius.com/opt-out',
        actions: [
          { type: 'fill', selector: 'input[name="firstName"]', field_name: 'first_name', value: '{{first_name}}' },
          { type: 'fill', selector: 'input[name="lastName"]', field_name: 'last_name', value: '{{last_name}}' },
          { type: 'fill', selector: 'input[name="state"]', field_name: 'state', value: '{{state}}' },
          { type: 'click', selector: 'button[type="submit"]' },
          { type: 'wait', timeout: 5000 },
        ],
        wait_for: '.search-results, .no-results',
      },
      {
        name: 'select_record',
        actions: [
          { type: 'click', selector: 'input[type="checkbox"].record-select' },
          { type: 'click', selector: 'button:has-text("Next")' },
          { type: 'wait', timeout: 3000 },
        ],
      },
      {
        name: 'fill_contact_info',
        actions: [
          { type: 'fill', selector: 'input[name="email"]', field_name: 'email', value: '{{email}}' },
          { type: 'fill', selector: 'input[name="confirmEmail"]', field_name: 'confirm_email', value: '{{email}}' },
          { type: 'click', selector: 'input[type="checkbox"][name="confirm"]' },
          { type: 'click', selector: 'button:has-text("Submit")' },
          { type: 'wait', timeout: 5000 },
        ],
        wait_for: '.confirmation, .success-message, .thank-you',
      },
    ],
    success_indicators: ['confirmation', 'email sent', 'submitted successfully', 'thank you'],
    failure_indicators: ['error', 'failed', 'invalid', 'required field'],
    notes: 'Multi-step form with record search and selection',
  },

  // ========== SPOKEO ==========
  {
    domain: 'spokeo.com',
    name: 'Spokeo',
    optout_url: 'https://www.spokeo.com/opt_out/new',
    form_steps: [
      {
        name: 'navigate_to_optout',
        url: 'https://www.spokeo.com/opt_out/new',
        actions: [
          { type: 'screenshot', name: 'initial_page', description: 'Initial opt-out page' },
        ],
        wait_for: 'form, .opt-out-form, input[name="email"]',
      },
      {
        name: 'search_profile',
        actions: [
          { type: 'fill', selector: 'input[name="url"]', field_name: 'profile_url', value: '{{profile_url}}' },
          { type: 'fill', selector: 'input[name="email"]', field_name: 'email', value: '{{email}}' },
          { type: 'click', selector: 'button[type="submit"]' },
          { type: 'wait', timeout: 5000 },
        ],
        wait_for: '.confirmation, .email-sent, .success',
      },
    ],
    success_indicators: ['email sent', 'check your email', 'confirmation', 'success'],
    failure_indicators: ['error', 'not found', 'invalid url'],
    notes: 'Requires profile URL from search results',
  },

  // ========== WHITEPAGES ==========
  {
    domain: 'whitepages.com',
    name: 'Whitepages',
    optout_url: 'https://support.whitepages.com/hc/en-us/articles/115010106866-How-do-I-edit-or-remove-a-personal-listing-',
    form_steps: [
      {
        name: 'find_profile',
        url: 'https://www.whitepages.com/',
        actions: [
          { type: 'fill', selector: 'input[name="who"]', field_name: 'name', value: '{{full_name}}' },
          { type: 'fill', selector: 'input[name="where"]', field_name: 'location', value: '{{city}}, {{state}}' },
          { type: 'click', selector: 'button[type="submit"]' },
          { type: 'wait', timeout: 5000 },
        ],
      },
      {
        name: 'select_and_remove',
        actions: [
          { type: 'click', selector: '.person-result:first-child a' },
          { type: 'wait', timeout: 3000 },
          { type: 'screenshot', name: 'profile_page', description: 'Profile page before removal' },
          { type: 'click', selector: 'a:has-text("Remove"), button:has-text("Remove")' },
          { type: 'wait', timeout: 3000 },
          { type: 'fill', selector: 'input[name="email"]', field_name: 'email', value: '{{email}}' },
          { type: 'click', selector: 'button:has-text("Submit")' },
          { type: 'wait', timeout: 5000 },
        ],
      },
    ],
    success_indicators: ['removal request submitted', 'confirmation email', 'success'],
    failure_indicators: ['error', 'unable to process'],
    notes: 'Requires finding profile first, then initiating removal',
  },

  // ========== BEENVERIFIED ==========
  {
    domain: 'beenverified.com',
    name: 'BeenVerified',
    optout_url: 'https://www.beenverified.com/opt-out',
    form_steps: [
      {
        name: 'search_and_select',
        url: 'https://www.beenverified.com/opt-out',
        actions: [
          { type: 'fill', selector: 'input[name="firstName"]', field_name: 'first_name', value: '{{first_name}}' },
          { type: 'fill', selector: 'input[name="lastName"]', field_name: 'last_name', value: '{{last_name}}' },
          { type: 'select', selector: 'select[name="state"]', option: { value: '{{state}}' } },
          { type: 'click', selector: 'button[type="submit"]' },
          { type: 'wait', timeout: 5000 },
        ],
        wait_for: '.search-results, .results-list',
      },
      {
        name: 'select_record',
        actions: [
          { type: 'click', selector: '.result-item:first-child input[type="radio"]' },
          { type: 'click', selector: 'button:has-text("Next")' },
          { type: 'wait', timeout: 3000 },
        ],
      },
      {
        name: 'confirm_removal',
        actions: [
          { type: 'fill', selector: 'input[name="email"]', field_name: 'email', value: '{{email}}' },
          { type: 'click', selector: 'input[type="checkbox"][name="confirm"]' },
          { type: 'click', selector: 'button:has-text("Submit")' },
          { type: 'wait', timeout: 5000 },
        ],
        wait_for: '.confirmation, .success, .thank-you',
      },
    ],
    success_indicators: ['request submitted', 'confirmation', 'success', 'thank you'],
    failure_indicators: ['error', 'failed', 'try again'],
    notes: 'Three-step process: search → select → confirm',
  },

  // ========== TRUTHFINDER ==========
  {
    domain: 'truthfinder.com',
    name: 'TruthFinder',
    optout_url: 'https://www.truthfinder.com/opt-out/',
    form_steps: [
      {
        name: 'optout_form',
        url: 'https://www.truthfinder.com/opt-out/',
        actions: [
          { type: 'fill', selector: 'input[name="firstName"]', field_name: 'first_name', value: '{{first_name}}' },
          { type: 'fill', selector: 'input[name="lastName"]', field_name: 'last_name', value: '{{last_name}}' },
          { type: 'select', selector: 'select[name="state"]', option: { value: '{{state}}' } },
          { type: 'click', selector: 'button[type="submit"]' },
          { type: 'wait', timeout: 5000 },
        ],
        wait_for: '.results, .no-results, .confirmation',
      },
      {
        name: 'select_and_submit',
        actions: [
          { 
            type: 'check', 
            selector: '.result:first-child input[type="checkbox"]',
            condition: { selector: '.result', exists: true }
          },
          { type: 'click', selector: 'button:has-text("Next")' },
          { type: 'wait', timeout: 3000 },
          { type: 'fill', selector: 'input[name="email"]', field_name: 'email', value: '{{email}}' },
          { type: 'click', selector: 'button:has-text("Submit")' },
          { type: 'wait', timeout: 5000 },
        ],
      },
    ],
    success_indicators: ['submitted', 'confirmation', 'success'],
    failure_indicators: ['error', 'failed'],
    notes: 'Similar to BeenVerified process',
  },

  // ========== INSTANT CHECKMATE ==========
  {
    domain: 'instantcheckmate.com',
    name: 'Instant Checkmate',
    optout_url: 'https://www.instantcheckmate.com/opt-out/',
    form_steps: [
      {
        name: 'search_profile',
        url: 'https://www.instantcheckmate.com/opt-out/',
        actions: [
          { type: 'fill', selector: 'input[name="firstName"]', field_name: 'first_name', value: '{{first_name}}' },
          { type: 'fill', selector: 'input[name="lastName"]', field_name: 'last_name', value: '{{last_name}}' },
          { type: 'select', selector: 'select[name="state"]', option: { value: '{{state}}' } },
          { type: 'click', selector: 'button[type="submit"]' },
          { type: 'wait', timeout: 5000 },
        ],
      },
      {
        name: 'select_and_complete',
        actions: [
          { type: 'click', selector: '.record:first-child input[type="checkbox"]' },
          { type: 'click', selector: 'button:has-text("Next")' },
          { type: 'wait', timeout: 3000 },
          { type: 'fill', selector: 'input[name="email"]', field_name: 'email', value: '{{email}}' },
          { type: 'click', selector: 'button:has-text("Submit")' },
          { type: 'wait', timeout: 5000 },
        ],
      },
    ],
    success_indicators: ['submitted', 'confirmation', 'success'],
    failure_indicators: ['error', 'failed'],
    notes: 'Same parent company as TruthFinder',
  },

  // ========== ACXIOM ==========
  {
    domain: 'acxiom.com',
    name: 'Acxiom',
    optout_url: 'https://www.acxiom.com/optout/',
    form_steps: [
      {
        name: 'acxiom_optout',
        url: 'https://www.acxiom.com/optout/',
        actions: [
          { type: 'fill', selector: 'input[name="firstName"]', field_name: 'first_name', value: '{{first_name}}' },
          { type: 'fill', selector: 'input[name="lastName"]', field_name: 'last_name', value: '{{last_name}}' },
          { type: 'fill', selector: 'input[name="streetAddress"]', field_name: 'address', value: '{{current_address}}' },
          { type: 'fill', selector: 'input[name="city"]', field_name: 'city', value: '{{city}}' },
          { type: 'select', selector: 'select[name="state"]', option: { value: '{{state}}' } },
          { type: 'fill', selector: 'input[name="zipCode"]', field_name: 'zip', value: '{{zip}}' },
          { type: 'fill', selector: 'input[name="email"]', field_name: 'email', value: '{{email}}' },
          { type: 'fill', selector: 'input[name="phone"]', field_name: 'phone', value: '{{phone}}' },
          { type: 'check', selector: 'input[name="optOutMarketing"]' },
          { type: 'check', selector: 'input[name="optOutSharing"]' },
          { type: 'click', selector: 'button[type="submit"]' },
          { type: 'wait', timeout: 5000 },
        ],
        wait_for: '.confirmation, .success, .thank-you',
      },
    ],
    success_indicators: ['submitted successfully', 'confirmation', 'thank you'],
    failure_indicators: ['error', 'failed', 'invalid'],
    notes: 'Major data broker - comprehensive opt-out form',
  },

  // ========== EXPERIAN ==========
  {
    domain: 'experian.com',
    name: 'Experian',
    optout_url: 'https://www.experian.com/help/opt-out.html',
    form_steps: [
      {
        name: 'navigate_optout',
        url: 'https://www.experian.com/help/opt-out.html',
        actions: [
          { type: 'click', selector: 'a:has-text("Opt-Out Form")' },
          { type: 'wait', timeout: 3000 },
        ],
      },
      {
        name: 'fill_experian_form',
        actions: [
          { type: 'fill', selector: 'input[name="firstName"]', field_name: 'first_name', value: '{{first_name}}' },
          { type: 'fill', selector: 'input[name="lastName"]', field_name: 'last_name', value: '{{last_name}}' },
          { type: 'fill', selector: 'input[name="ssn"]', field_name: 'ssn_last4', value: 'XXXX' },
          { type: 'fill', selector: 'input[name="dob"]', field_name: 'dob', value: '{{dob}}' },
          { type: 'fill', selector: 'input[name="address"]', field_name: 'address', value: '{{current_address}}' },
          { type: 'fill', selector: 'input[name="city"]', field_name: 'city', value: '{{city}}' },
          { type: 'select', selector: 'select[name="state"]', option: { value: '{{state}}' } },
          { type: 'fill', selector: 'input[name="zip"]', field_name: 'zip', value: '{{zip}}' },
          { type: 'click', selector: 'input[name="optOut"][value="all"]' },
          { type: 'click', selector: 'button[type="submit"]' },
          { type: 'wait', timeout: 5000 },
        ],
        wait_for: '.confirmation, .success, .reference-number',
      },
    ],
    success_indicators: ['confirmation', 'reference number', 'submitted'],
    failure_indicators: ['error', 'invalid'],
    notes: 'Credit bureau - requires additional verification',
    manual_override_required: true,
  },

  // ========== EQUIFAX ==========
  {
    domain: 'equifax.com',
    name: 'Equifax',
    optout_url: 'https://www.equifax.com/personal/credit-report-services/opt-out/',
    form_steps: [
      {
        name: 'equifax_optout',
        url: 'https://www.equifax.com/personal/credit-report-services/opt-out/',
        actions: [
          { type: 'fill', selector: 'input[name="firstName"]', field_name: 'first_name', value: '{{first_name}}' },
          { type: 'fill', selector: 'input[name="lastName"]', field_name: 'last_name', value: '{{last_name}}' },
          { type: 'fill', selector: 'input[name="ssn"]', field_name: 'ssn_last4', value: 'XXXX' },
          { type: 'fill', selector: 'input[name="address"]', field_name: 'address', value: '{{current_address}}' },
          { type: 'fill', selector: 'input[name="city"]', field_name: 'city', value: '{{city}}' },
          { type: 'select', selector: 'select[name="state"]', option: { value: '{{state}}' } },
          { type: 'fill', selector: 'input[name="zip"]', field_name: 'zip', value: '{{zip}}' },
          { type: 'click', selector: 'button[type="submit"]' },
          { type: 'wait', timeout: 5000 },
        ],
        wait_for: '.confirmation, .success',
      },
    ],
    success_indicators: ['confirmation', 'submitted'],
    failure_indicators: ['error', 'unable'],
    notes: 'Credit bureau - may require additional verification',
    manual_override_required: true,
  },

  // ========== TRANSUNION ==========
  {
    domain: 'transunion.com',
    name: 'TransUnion',
    optout_url: 'https://www.transunion.com/credit-reports/opt-out',
    form_steps: [
      {
        name: 'transunion_optout',
        url: 'https://www.transunion.com/credit-reports/opt-out',
        actions: [
          { type: 'fill', selector: 'input[name="firstName"]', field_name: 'first_name', value: '{{first_name}}' },
          { type: 'fill', selector: 'input[name="lastName"]', field_name: 'last_name', value: '{{last_name}}' },
          { type: 'fill', selector: 'input[name="address"]', field_name: 'address', value: '{{current_address}}' },
          { type: 'fill', selector: 'input[name="city"]', field_name: 'city', value: '{{city}}' },
          { type: 'select', selector: 'select[name="state"]', option: { value: '{{state}}' } },
          { type: 'fill', selector: 'input[name="zip"]', field_name: 'zip', value: '{{zip}}' },
          { type: 'fill', selector: 'input[name="ssn"]', field_name: 'ssn_last4', value: 'XXXX' },
          { type: 'click', selector: 'button[type="submit"]' },
          { type: 'wait', timeout: 5000 },
        ],
        wait_for: '.confirmation, .success',
      },
    ],
    success_indicators: ['confirmation', 'submitted'],
    failure_indicators: ['error'],
    notes: 'Credit bureau - similar process to Experian/Equifax',
    manual_override_required: true,
  },

  // ========== LEXISNEXIS ==========
  {
    domain: 'lexisnexis.com',
    name: 'LexisNexis',
    optout_url: 'https://www.lexisnexis.com/privacy-center/consumer-data-privacy-requests/',
    form_steps: [
      {
        name: 'lexisnexis_optout',
        url: 'https://www.lexisnexis.com/privacy-center/consumer-data-privacy-requests/',
        actions: [
          { type: 'click', selector: 'a:has-text("Submit Request")' },
          { type: 'wait', timeout: 3000 },
          { type: 'fill', selector: 'input[name="firstName"]', field_name: 'first_name', value: '{{first_name}}' },
          { type: 'fill', selector: 'input[name="lastName"]', field_name: 'last_name', value: '{{last_name}}' },
          { type: 'fill', selector: 'input[name="address"]', field_name: 'address', value: '{{current_address}}' },
          { type: 'fill', selector: 'input[name="city"]', field_name: 'city', value: '{{city}}' },
          { type: 'select', selector: 'select[name="state"]', option: { value: '{{state}}' } },
          { type: 'fill', selector: 'input[name="zip"]', field_name: 'zip', value: '{{zip}}' },
          { type: 'fill', selector: 'input[name="email"]', field_name: 'email', value: '{{email}}' },
          { type: 'select', selector: 'select[name="requestType"]', option: { label: 'Delete my data' } },
          { type: 'click', selector: 'input[type="checkbox"][name="confirm"]' },
          { type: 'click', selector: 'button[type="submit"]' },
          { type: 'wait', timeout: 5000 },
        ],
        wait_for: '.confirmation, .success, .reference',
      },
    ],
    success_indicators: ['confirmation', 'reference', 'submitted'],
    failure_indicators: ['error', 'unable'],
    notes: 'Major legal/data broker - requires detailed information',
    manual_override_required: true,
  },
]
