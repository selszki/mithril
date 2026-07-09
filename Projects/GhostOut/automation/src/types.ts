export interface PersonalInfo {
  full_name: string
  current_address: string
  previous_addresses?: string[]
  email: string
  phone: string
  dob?: string
  city?: string
  state?: string
  zip?: string
}

export interface OptOutRequest {
  broker_name: string
  broker_domain: string
  optout_url: string
  personal_info: PersonalInfo
  legal_basis: string
  jurisdiction: string
  run_id: string
}

export interface OptOutResult {
  success: boolean
  status: 'success' | 'completed' | 'failed' | 'manual_required' | 'captcha_detected'
  message: string
  confirmation_text?: string
  confirmation_number?: string
  screenshots: Screenshot[]
  form_data_submitted: Record<string, string>
  detected_captcha: boolean
  requires_manual: boolean
  error_details?: string
  next_steps?: string
  estimated_time?: string
}

export interface Screenshot {
  name: string
  path: string
  description: string
  timestamp: string
}

export interface SiteConfig {
  domain: string
  name: string
  optout_url: string
  form_steps: FormStep[]
  captcha_selector?: string
  success_indicators: string[]
  failure_indicators: string[]
  manual_override_required?: boolean
  notes?: string
}

export interface FormStep {
  name: string
  url?: string
  actions: FormAction[]
  wait_for?: string
  wait_timeout?: number
}

export interface FormAction {
  type: 'navigate' | 'fill' | 'click' | 'select' | 'upload' | 'wait' | 'screenshot' | 'check' | 'javascript'
  selector?: string
  field_name?: string
  value?: string | string[] | boolean
  option?: { label?: string; value?: string; index?: number }
  timeout?: number
  condition?: {
    selector: string
    exists?: boolean
    visible?: boolean
    text?: string
  }
}
