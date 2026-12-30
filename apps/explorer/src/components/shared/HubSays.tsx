import { HubReported, Term } from '@vocdoni/wardens-ui'

/** `HubReported` with the word "hub" explained on the spot, for pages a first-time reader lands on. */
export const HubSays = ({ tail = '' }: { tail?: string }) => (
  <HubReported>
    {/* One child: the chip is a flex row and would space the term away from its comma. */}
    <span>
      Reported by the <Term id='hub'>hub</Term>
      {tail}
    </span>
  </HubReported>
)
