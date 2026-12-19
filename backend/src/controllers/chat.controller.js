export function createChatController({ chatService, guestService }) {
  return {
    async send(req, res) {
      const result = await chatService.sendMessage({
        req,
        res,
        ...req.validated.body,
      });
      res.json(result);
    },

    history(req, res) {
      const ownerType = req.auth.type;
      const ownerId = req.auth.type === 'user' ? req.auth.user.id : req.auth.guestId;
      if (!ownerId) {
        return res.status(404).json({ error: { code: 'DOCUMENT_NOT_FOUND', message: 'Document not found.' } });
      }
      const messages = chatService.getHistory({
        documentId: req.validated.query.documentId,
        ownerType,
        ownerId,
        limit: req.validated.query.limit,
      });
      return res.json({ messages });
    },

    guestStatus(req, res) {
      if (req.auth.type === 'user') {
        return res.json({ isGuest: false, loginRequired: false, unlimitedChats: true });
      }
      const status = guestService.checkGuestStatus(req.auth.guestId, req.ipHash);
      return res.json(status);
    },
  };
}
